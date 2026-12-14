import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  build7735hsP5Manifest,
  CANONICAL_LINEAGE24_VERIFICATION_SURFACES,
  EXPECTED_DISK_BYTES,
  EXPECTED_GPT_PARTITION_COUNT,
  EXPECTED_LINEAGE24_SURFACE_COUNT,
  EXPECTED_NIC_DRIVERS,
  EXPECTED_SCORECARD_ROW_COUNT,
  EXPECTED_SCORECARD_WEIGHT_SUM,
  EXPECTED_SECURE_BOOT_KEYS,
  EXPECTED_YELLOW_CARP_BLOBS,
  ManifestBuilderError,
  verify7735hsP5Manifest,
  type P5RamLiveManifestOutput,
} from "./build-7735hs-p5-manifest.mts";
import type { DistributionProfileSpec, Hardware7735hsSpec } from "./p5-7735hs-accept.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const BUILDER_PATH = resolve(REPO_ROOT, "tools/build-7735hs-p5-manifest.mts");

function loadRawSpecs(): { profile: DistributionProfileSpec; hardware: Hardware7735hsSpec } {
  const profile = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/profile.json"), "utf8"),
  ) as DistributionProfileSpec;
  const hardware = JSON.parse(
    readFileSync(
      resolve(REPO_ROOT, "distributions/7735hs-lineageos24/hardware-7735hs.json"),
      "utf8",
    ),
  ) as Hardware7735hsSpec;
  return { profile, hardware };
}

function expectManifestError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => {
      assert.ok(
        err instanceof ManifestBuilderError,
        `expected ManifestBuilderError(${expectedCode}), got ${String(err)}`,
      );
      assert.equal(err.code, expectedCode);
      return true;
    },
    `expected ManifestBuilderError(${expectedCode})`,
  );
}

test("build7735hsP5Manifest produces deterministic DAG-CBOR CIDv1 manifest binding all canonical 7735HS P5 artifacts", () => {
  const run1 = build7735hsP5Manifest({ repoRoot: REPO_ROOT });
  const run2 = build7735hsP5Manifest({ repoRoot: REPO_ROOT });

  assert.match(run1.manifestCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.manifestCidType, ":cid/p5-7735hs-ram-live-manifest");
  assert.equal(run1.manifestCid, run2.manifestCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);

  // Physical gate strictly enforced fail-closed
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.payload.physicalGate.requiresOwnerPhysicalGate, true);
  assert.equal(run1.payload.physicalGate.physicalScorePct, 0);
  assert.equal(run1.payload.physicalGate.physicalAcceptanceClaimed, false);

  // Source file SHA-256 bindings match on-disk files
  const profileSha = createHash("sha256")
    .update(
      readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/profile.json"), "utf8"),
      "utf8",
    )
    .digest("hex");
  const hardwareSha = createHash("sha256")
    .update(
      readFileSync(
        resolve(REPO_ROOT, "distributions/7735hs-lineageos24/hardware-7735hs.json"),
        "utf8",
      ),
      "utf8",
    )
    .digest("hex");
  assert.equal(run1.payload.sourceBindings.profileSha256, profileSha);
  assert.equal(run1.payload.sourceBindings.hardwareSha256, hardwareSha);

  // UEFI Secure Boot policy
  assert.deepEqual(run1.payload.uefiSecureBootPolicy.keyHierarchy, [...EXPECTED_SECURE_BOOT_KEYS]);
  assert.equal(run1.payload.uefiSecureBootPolicy.required, true);

  // Exact 12 Yellow Carp blobs & Realtek/Intel NIC inventory
  assert.equal(run1.payload.gpuFirmwareInventory.yellowCarpBlobCount, 12);
  assert.deepEqual(
    run1.payload.gpuFirmwareInventory.yellowCarpBlobs.map((b) => b.path),
    [...EXPECTED_YELLOW_CARP_BLOBS],
  );
  assert.deepEqual(run1.payload.nicInventory.ethernetDrivers, [...EXPECTED_NIC_DRIVERS]);
  assert.equal(run1.payload.nicInventory.primaryPhysicalNic.driver, "r8169");
  assert.equal(run1.payload.nicInventory.qemuMimicNic, "e1000e");

  // Exact 14-partition 512e GPT geometry (256,060,514,304 B)
  assert.equal(run1.payload.storageGptGeometry.diskBytes, EXPECTED_DISK_BYTES);
  assert.equal(run1.payload.storageGptGeometry.sectorFormat, "512e");
  assert.equal(run1.payload.storageGptGeometry.logicalSectorBytes, 512);
  assert.equal(run1.payload.storageGptGeometry.physicalSectorBytes, 4096);
  assert.equal(run1.payload.storageGptGeometry.reject4Kn, true);
  assert.equal(run1.payload.storageGptGeometry.partitionCount, EXPECTED_GPT_PARTITION_COUNT);
  assert.equal(run1.payload.storageGptGeometry.partitions.length, EXPECTED_GPT_PARTITION_COUNT);

  // All 55 ChromeOS-grade KOTOBA-1036 scorecard rows + 36 LineageOS 24 differential verification surfaces
  assert.equal(run1.payload.scorecardV1.rowCount, EXPECTED_SCORECARD_ROW_COUNT);
  assert.equal(run1.payload.scorecardV1.weightSum, EXPECTED_SCORECARD_WEIGHT_SUM);
  assert.equal(run1.payload.scorecardV1.rows.length, EXPECTED_SCORECARD_ROW_COUNT);
  assert.equal(run1.payload.scorecardV1.physicalScorePct, 0);
  assert.equal(run1.payload.scorecardV1.requiresOwnerPhysicalGate, true);

  assert.equal(
    run1.payload.lineage24DifferentialSurfaces.surfaceCount,
    EXPECTED_LINEAGE24_SURFACE_COUNT,
  );
  assert.equal(
    run1.payload.lineage24DifferentialSurfaces.surfaces.length,
    EXPECTED_LINEAGE24_SURFACE_COUNT,
  );
  assert.equal(run1.payload.lineage24DifferentialSurfaces.layerCount, 10);
  assert.equal(run1.payload.lineage24DifferentialSurfaces.totalLayerWeightBp, 1000);
  assert.equal(run1.payload.lineage24DifferentialSurfaces.physicalScorePct, 0);
  assert.equal(run1.payload.lineage24DifferentialSurfaces.requiresOwnerPhysicalGate, true);

  // Verify round-trip succeeds
  const verified = verify7735hsP5Manifest(run1, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.manifestCid, run1.manifestCid);
});

test("fail-closed: rejects source hash tamper and post-seal manifest payload tamper", () => {
  const valid = build7735hsP5Manifest({ repoRoot: REPO_ROOT });

  // 1. Expected profile SHA-256 mismatch
  expectManifestError(
    () =>
      build7735hsP5Manifest({
        repoRoot: REPO_ROOT,
        expectedProfileSha256: "a".repeat(64),
      }),
    "ERR_SOURCE_HASH_TAMPER",
  );

  // 2. Expected hardware SHA-256 mismatch
  expectManifestError(
    () =>
      build7735hsP5Manifest({
        repoRoot: REPO_ROOT,
        expectedHardwareSha256: "b".repeat(64),
      }),
    "ERR_SOURCE_HASH_TAMPER",
  );

  // 3. Post-seal payload tamper detected by DAG-CBOR CIDv1 verification
  const tamperedPayload: P5RamLiveManifestOutput = structuredClone(valid);
  tamperedPayload.payload.deviceId = "tampered-device-id";
  expectManifestError(
    () => verify7735hsP5Manifest(tamperedPayload, { repoRoot: REPO_ROOT }),
    "ERR_MANIFEST_DIGEST_MISMATCH",
  );

  // 4. On-disk source file modified after manifest was sealed
  const tempRoot = mkdtempSync(join(tmpdir(), "aiueos-manifest-tamper-"));
  try {
    cpSync(
      resolve(REPO_ROOT, "distributions/7735hs-lineageos24"),
      resolve(tempRoot, "distributions/7735hs-lineageos24"),
      { recursive: true },
    );
    const tamperedHardwarePath = resolve(
      tempRoot,
      "distributions/7735hs-lineageos24/hardware-7735hs.json",
    );
    const hwText = readFileSync(tamperedHardwarePath, "utf8");
    writeFileSync(tamperedHardwarePath, `${hwText}\n`, "utf8");

    expectManifestError(
      () => verify7735hsP5Manifest(valid, { repoRoot: tempRoot }),
      "ERR_SOURCE_HASH_TAMPER",
    );
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("fail-closed: rejects 4Kn sector geometry, wrong disk size, and corrupted 14-part GPT layout", () => {
  const { hardware: hw4kn } = loadRawSpecs();
  hw4kn.storage.logicalSectorBytes = 4096;
  hw4kn.storage.sectorFormat = "4Kn";
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hw4kn }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );

  const { hardware: hwAllow4kn } = loadRawSpecs();
  hwAllow4kn.storage.reject4Kn = false;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwAllow4kn }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );

  const { hardware: hwBadSize } = loadRawSpecs();
  hwBadSize.storage.diskBytes = 512_110_190_592;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwBadSize }),
    "ERR_DISK_SIZE_MISMATCH",
  );

  const { hardware: hwMissingPart } = loadRawSpecs();
  hwMissingPart.storage.gpt.partitions.pop();
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwMissingPart }),
    "ERR_GPT_LAYOUT_MISMATCH",
  );

  const { hardware: hwOverlapPart } = loadRawSpecs();
  hwOverlapPart.storage.gpt.partitions[2].firstLba =
    hwOverlapPart.storage.gpt.partitions[1].firstLba + 10;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwOverlapPart }),
    "ERR_GPT_LAYOUT_MISMATCH",
  );
});

test("fail-closed: rejects missing Yellow Carp firmware blob, missing Secure Boot key, and missing NIC driver", () => {
  const { hardware: hwMissingBlob } = loadRawSpecs();
  hwMissingBlob.gpu.yellowCarpFirmwareBlobs.pop();
  hwMissingBlob.gpu.yellowCarpFirmwareBlobCount = 11;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwMissingBlob }),
    "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
  );

  const { hardware: hwWrongBlobName } = loadRawSpecs();
  hwWrongBlobName.gpu.yellowCarpFirmwareBlobs[0] = {
    path: "amdgpu/yellow_carp_unknown.bin",
    subsystem: "PSP/ASD",
  };
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwWrongBlobName }),
    "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
  );

  const { hardware: hwMissingKey } = loadRawSpecs();
  hwMissingKey.firmware.secureBoot.keyHierarchy = ["PK-v1", "KEK-v1", "db-v1"];
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwMissingKey }),
    "ERR_SECURE_BOOT_KEY_MISMATCH",
  );

  const { hardware: hwMissingNic } = loadRawSpecs();
  hwMissingNic.network.ethernetDrivers = ["r8169", "e1000e"];
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, hardwareOverride: hwMissingNic }),
    "ERR_NIC_INVENTORY_MISMATCH",
  );
});

test("fail-closed: rejects scorecard weight sum != 100, row count != 55, and LineageOS surface count != 36", () => {
  const { profile: badWeight } = loadRawSpecs();
  badWeight.scorecardV1.rows[0].weight += 1;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, profileOverride: badWeight }),
    "ERR_SCORECARD_WEIGHT_SUM",
  );

  const { profile: missingRow } = loadRawSpecs();
  missingRow.scorecardV1.rows.pop();
  missingRow.scorecardV1.rows[0].weight += 1; // keep weight sum at 100 to isolate row count
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, profileOverride: missingRow }),
    "ERR_SCORECARD_ROWS_INCOMPLETE",
  );

  const truncatedSurfaces = CANONICAL_LINEAGE24_VERIFICATION_SURFACES.slice(0, 35);
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, surfacesOverride: truncatedSurfaces }),
    "ERR_SURFACE_COUNT_MISMATCH",
  );
});

test("fail-closed: rejects setting physicalScorePct > 0 or disabling requiresOwnerPhysicalGate without physical readback", () => {
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, requestedPhysicalScorePct: 15 }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, requiresOwnerPhysicalGate: false }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, verifiedPhysicalReadbackPresent: true }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const { profile: nonZeroProfile } = loadRawSpecs();
  nonZeroProfile.physicalReferenceMachine.physicalScorePct = 42;
  expectManifestError(
    () => build7735hsP5Manifest({ repoRoot: REPO_ROOT, profileOverride: nonZeroProfile }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const valid = build7735hsP5Manifest({ repoRoot: REPO_ROOT });
  const forged = structuredClone(valid) as unknown as {
    physicalScorePct: number;
    payload: { physicalGate: { physicalScorePct: number } };
  };
  forged.physicalScorePct = 100;
  forged.payload.physicalGate.physicalScorePct = 100;
  expectManifestError(
    () => verify7735hsP5Manifest(forged as unknown as P5RamLiveManifestOutput, { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
});

test("CLI subprocess: supports --dry-run, --out + --verify round-trip, and rejects prohibited flags fail-closed", () => {
  const dryStdout = execFileSync(process.execPath, [BUILDER_PATH, "--dry-run"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  const dryParsed = JSON.parse(dryStdout) as P5RamLiveManifestOutput;
  assert.match(dryParsed.manifestCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(dryParsed.requiresOwnerPhysicalGate, true);
  assert.equal(dryParsed.physicalScorePct, 0);
  assert.equal(dryParsed.payload.scorecardV1.rowCount, 55);
  assert.equal(dryParsed.payload.lineage24DifferentialSurfaces.surfaceCount, 36);

  // --out + --verify round-trip
  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-manifest-cli-"));
  try {
    const outFile = join(tmpDir, "7735hs-p5-manifest.json");
    execFileSync(process.execPath, [BUILDER_PATH, "--out", outFile], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const verifyOut = execFileSync(process.execPath, [BUILDER_PATH, "--verify", outFile], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const verifyParsed = JSON.parse(verifyOut) as { verified: boolean; manifestCid: string };
    assert.equal(verifyParsed.verified, true);
    assert.equal(verifyParsed.manifestCid, dryParsed.manifestCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  // Negative CLI guardrails
  const rejections: Array<{ args: string[]; code: string }> = [
    { args: ["--physical-score-pct", "10"], code: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--skip-owner-physical-gate"], code: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--count-qemu-as-physical"], code: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--vm-kind", "awai-vm-linux"], code: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--allow-otehon-fallback"], code: "ERR_OTEHON_RUNTIME_FALLBACK" },
    { args: ["--unknown-flag"], code: "ERR_UNKNOWN_FLAG" },
  ];

  for (const tc of rejections) {
    let failed = false;
    try {
      execFileSync(process.execPath, [BUILDER_PATH, ...tc.args], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err: unknown) {
      failed = true;
      const e = err as { status: number; stderr: string };
      assert.equal(e.status, 2);
      const parsed = JSON.parse(e.stderr.trim()) as { ok: boolean; errorCode: string };
      assert.equal(parsed.ok, false);
      assert.equal(parsed.errorCode, tc.code);
    }
    assert.equal(failed, true, `CLI must fail with exit 2 for ${tc.args.join(" ")}`);
  }
});
