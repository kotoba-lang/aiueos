import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  computePhysicalEvidenceDigest,
  evaluateCuttlefishDiff,
  evaluatePhysicalP5Verify,
  evaluateQemuMimic,
  loadAndValidateDistributionProfile,
  P5AcceptanceError,
  parseCliArgs,
  runP5AcceptHarness,
  type CuttlefishDiffReceiptInput,
  type HostQemuTooling,
  type LoadedProfileBundle,
  type PhysicalP5ReceiptInput,
  type PhysicalScorecardRowObservation,
  type QemuMimicReceiptInput,
} from "./p5-7735hs-accept.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const HARNESS_PATH = resolve(REPO_ROOT, "tools/p5-7735hs-accept.mts");

const MOCK_TOOLING: HostQemuTooling = {
  qemuBinary: "/opt/homebrew/bin/qemu-system-x86_64",
  qemuVersion: "QEMU emulator version 9.2.0",
  ovmfCodePath: "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
  readyForLocalQemuRun: true,
};

function buildValidPhysicalReceipt(
  bundle: LoadedProfileBundle,
  overrides: {
    rowTransform?: (row: PhysicalScorecardRowObservation, idx: number) => PhysicalScorecardRowObservation;
    mutateAfterDigest?: (r: PhysicalP5ReceiptInput) => void;
    mutateBeforeDigest?: (r: PhysicalP5ReceiptInput) => void;
  } = {},
): PhysicalP5ReceiptInput {
  const rows: PhysicalScorecardRowObservation[] = bundle.profile.scorecardV1.rows.map((r, idx) => {
    const base: PhysicalScorecardRowObservation = {
      id: r.id,
      weight: r.weight,
      status: "pass",
      rowEvidenceLevel: r.requiredLevel,
      evidenceRef: `evidence://7735hs-p5/20261215/${r.id}.cbor`,
    };
    return overrides.rowTransform ? overrides.rowTransform(base, idx) : base;
  });

  const receipt: PhysicalP5ReceiptInput = {
    schema: "aiueos.physical-7735hs-receipt.v1",
    evidenceLevel: "release",
    targetKind: "physical-hardware",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    hardware: {
      smbiosUuid: bundle.hardware.identity.smbiosUuid,
      cpuid: {
        vendor: bundle.hardware.cpu.vendor,
        family: bundle.hardware.cpu.cpuid.family,
        model: bundle.hardware.cpu.cpuid.model,
        cores: bundle.hardware.cpu.cores,
        threads: bundle.hardware.cpu.threads,
        hypervisorPresent: false,
      },
      storage: {
        diskBytes: bundle.hardware.storage.diskBytes,
        logicalSectorBytes: 512,
        physicalSectorBytes: 4096,
        gpt: {
          diskGuid: bundle.hardware.storage.gpt.diskGuid,
          partitions: bundle.hardware.storage.gpt.partitions.map((p) => ({ ...p })),
        },
      },
      gpu: {
        driver: "amdgpu",
        loadedFirmwareBlobs: bundle.hardware.gpu.yellowCarpFirmwareBlobs.map((b) => b.path),
      },
      network: {
        nicDriver: "r8169",
      },
      firmware: {
        uefi: true,
        secureBootEnabled: true,
        enrolledKeys: ["PK-v1", "KEK-v1", "db-v1", "db-v2"],
      },
    },
    scorecard: {
      schema: "aiueos.chromeos-scorecard.v1",
      rows,
    },
    thirdPartyReadback: {
      executorId: "owner-runner-7735hs",
      verifierId: "independent-auditor-01",
      verified: true,
      verifiedAt: "2026-12-15T01:00:00Z",
      receiptDigestSha256: "",
    },
  };

  if (overrides.mutateBeforeDigest) {
    overrides.mutateBeforeDigest(receipt);
  }

  if (receipt.thirdPartyReadback) {
    receipt.thirdPartyReadback.receiptDigestSha256 = computePhysicalEvidenceDigest(
      receipt.hardware,
      receipt.scorecard,
    );
  }

  if (overrides.mutateAfterDigest) {
    overrides.mutateAfterDigest(receipt);
  }

  return receipt;
}

function expectGuardError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => {
      assert.ok(err instanceof P5AcceptanceError, `expected P5AcceptanceError, got ${String(err)}`);
      assert.equal(err.code, expectedCode);
      return true;
    },
    `expected P5AcceptanceError(${expectedCode})`,
  );
}

test("7735hs-lineageos24 distribution profile & hardware spec load cleanly with exact canonical invariants", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  assert.equal(bundle.profile.id, "7735hs-lineageos24");
  assert.equal(bundle.profile.invariants.noAospRuntimeFallback, true);
  assert.equal(bundle.profile.invariants.runtimeFallbackToLineageOs, false);
  assert.equal(bundle.profile.invariants.noLinuxVmPremise, true);
  assert.equal(bundle.profile.otehonOracle.repository, "network-awai/awai-os");
  assert.equal(bundle.profile.otehonOracle.oracleVm.vmKind, "awai-vm-android");
  assert.equal(bundle.profile.physicalReferenceMachine.physicalScorePct, 0);
  assert.equal(bundle.profile.physicalReferenceMachine.physicalAcceptanceStatus, "unverified");

  assert.equal(bundle.hardware.cpu.modelName, "AMD Ryzen 7 7735HS");
  assert.equal(bundle.hardware.cpu.cores, 8);
  assert.equal(bundle.hardware.cpu.threads, 16);
  assert.equal(bundle.hardware.gpu.yellowCarpFirmwareBlobs.length, 12);
  assert.equal(bundle.hardware.storage.diskBytes, 256060514304);
  assert.equal(bundle.hardware.storage.logicalSectorBytes, 512);
  assert.equal(bundle.hardware.storage.gpt.partitions.length, 14);
  assert.deepEqual(bundle.hardware.firmware.secureBoot.keyHierarchy, [
    "PK-v1",
    "KEK-v1",
    "db-v1",
    "db-v2",
  ]);

  assert.equal(bundle.profile.scorecardV1.rows.length, 55);
  const weightSum = bundle.profile.scorecardV1.rows.reduce((sum, r) => sum + r.weight, 0);
  assert.equal(weightSum, 100);
});

test("qemu-mimic --dry-run produces reproducible CIDv1 receipt with evidenceLevel='qemu' and physicalScorePct=0", () => {
  const run1 = runP5AcceptHarness(["--mode", "qemu-mimic", "--dry-run"], {
    repoRoot: REPO_ROOT,
    detectQemuFn: () => MOCK_TOOLING,
  });
  const run2 = runP5AcceptHarness(["--mode", "qemu-mimic", "--dry-run"], {
    repoRoot: REPO_ROOT,
    detectQemuFn: () => MOCK_TOOLING,
  });

  assert.equal(run1.mode, "qemu-mimic");
  assert.equal(run1.evidenceLevel, "qemu");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
});

test("qemu-mimic validates valid q35+OVMF+NVMe(512e)+e1000e+GOP receipt and refuses 4Kn sector size", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const validQemuReceipt: QemuMimicReceiptInput = {
    schema: "aiueos.qemu-mimic-receipt.v1",
    evidenceLevel: "qemu",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    machine: "q35",
    firmware: "OVMF",
    storage: {
      device: "nvme",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      gptPartitions: bundle.hardware.storage.gpt.partitions.map((p) => ({
        number: p.number,
        name: p.name,
        firstLba: p.firstLba,
        sectors: p.sectors,
      })),
    },
    nic: "e1000e",
    display: "gop",
    bootMarkers: ["AIUEOS_UEFI_GOP_OK", "AIUEOS_NVME_512E_OK"],
  };

  const out = evaluateQemuMimic(bundle, validQemuReceipt, false, MOCK_TOOLING);
  assert.equal(out.evidenceLevel, "qemu");
  assert.equal(out.physicalScorePct, 0);
  assert.equal(out.physicalAcceptanceClaimed, false);

  const fourKnReceipt: QemuMimicReceiptInput = {
    ...validQemuReceipt,
    storage: {
      ...validQemuReceipt.storage,
      logicalSectorBytes: 4096,
    },
  };
  expectGuardError(
    () => evaluateQemuMimic(bundle, fourKnReceipt, false, MOCK_TOOLING),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
});

test("cuttlefish-diff dry-run & receipt produce structured per-surface parity/gap breakdown with physicalScorePct=0", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const dryOut = evaluateCuttlefishDiff(bundle, null, true);
  assert.equal(dryOut.evidenceLevel, "cuttlefish-oracle");
  assert.equal(dryOut.physicalScorePct, 0);
  assert.equal(dryOut.physicalAcceptanceClaimed, false);
  const drySummary = dryOut.payload.surfaceSummary as {
    surfaceCount: number;
    totalWeightBp: number;
    verifiedParityBp: number;
    gapBp: number;
  };
  assert.equal(drySummary.surfaceCount, 10);
  assert.equal(drySummary.totalWeightBp, 1000);
  assert.equal(drySummary.verifiedParityBp, 0);
  assert.equal(drySummary.gapBp, 1000);

  const diffReceipt: CuttlefishDiffReceiptInput = {
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    otehonOracle: {
      repository: "network-awai/awai-os",
      lineageosVersion: "24.0",
      androidVersion: "17",
      manifestCommit: "913c6baa",
      hostAlias: "gad",
      vmKind: "awai-vm-android",
      oracleOnline: true,
    },
    surfaces: [
      {
        surfaceId: "L0-uefi-avb2-ab-boot",
        status: "parity",
        parityBp: 100,
        verifiedOnCuttlefish: true,
        gapKind: null,
      },
      {
        surfaceId: "L1-gki-syscall-wx-caps",
        status: "partial",
        parityBp: 60,
        verifiedOnCuttlefish: true,
        gapKind: "missing-aarch64-seccomp",
      },
    ],
  };

  const diffOut = evaluateCuttlefishDiff(bundle, diffReceipt, false);
  assert.equal(diffOut.evidenceLevel, "cuttlefish-oracle");
  assert.equal(diffOut.physicalScorePct, 0);
  const summary = diffOut.payload.surfaceSummary as {
    verifiedParityBp: number;
    gapBp: number;
    parityPct: number;
    gapPct: number;
    counts: { parity: number; partial: number; gap: number; unverified: number };
  };
  assert.equal(summary.verifiedParityBp, 160);
  assert.equal(summary.gapBp, 840);
  assert.equal(summary.parityPct, 16);
  assert.equal(summary.gapPct, 84);
  assert.deepEqual(summary.counts, { parity: 1, partial: 1, gap: 0, unverified: 8 });

  // Offline oracle must never credit Cuttlefish parity (KOTOBA-296: unverified = unachieved)
  const offlineReceipt: CuttlefishDiffReceiptInput = {
    ...diffReceipt,
    otehonOracle: { ...diffReceipt.otehonOracle, oracleOnline: false },
  };
  const offlineOut = evaluateCuttlefishDiff(bundle, offlineReceipt, false);
  const offlineSummary = offlineOut.payload.surfaceSummary as { verifiedParityBp: number; gapBp: number };
  assert.equal(offlineSummary.verifiedParityBp, 0);
  assert.equal(offlineSummary.gapBp, 1000);
});

test("physical-p5-verify accepts complete verified physical 7735HS receipt and enforces per-row evidence level", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  // Full 100% pass receipt
  const fullReceipt = buildValidPhysicalReceipt(bundle);
  const fullOut = evaluatePhysicalP5Verify(bundle, fullReceipt);
  assert.equal(fullOut.mode, "physical-p5-verify");
  assert.equal(fullOut.evidenceLevel, "release");
  assert.equal(fullOut.physicalScorePct, 100);
  assert.equal(fullOut.physicalAcceptanceClaimed, true);

  // Partial receipt: A3 (weight 3, requiredLevel='release') has only 'device' level -> must NOT earn points;
  // E1 (weight 7) is 'partial' -> must NOT earn pass points; expected score = 100 - 3 - 7 = 90
  const partialReceipt = buildValidPhysicalReceipt(bundle, {
    rowTransform: (row) => {
      if (row.id === "A3") return { ...row, rowEvidenceLevel: "device" };
      if (row.id === "E1") return { ...row, status: "partial" };
      return row;
    },
  });
  const partialOut = evaluatePhysicalP5Verify(bundle, partialReceipt);
  assert.equal(partialOut.physicalScorePct, 90);
});

test("KOTOBA-296 fail-closed: rejects qemu and cuttlefish receipts passed into physical-p5-verify (anti-conflation)", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const qemuReceipt = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.evidenceLevel = "qemu";
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, qemuReceipt),
    "ERR_EVIDENCE_CONFLATION",
  );

  const cuttlefishReceipt = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.evidenceLevel = "cuttlefish-oracle";
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, cuttlefishReceipt),
    "ERR_EVIDENCE_CONFLATION",
  );

  const cuttlefishAliasReceipt = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.evidenceLevel = "cuttlefish";
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, cuttlefishAliasReceipt),
    "ERR_EVIDENCE_CONFLATION",
  );

  const vmTargetReceipt = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.targetKind = "qemu-vm";
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, vmTargetReceipt),
    "ERR_EVIDENCE_CONFLATION",
  );

  const hypervisorBitReceipt = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.cpuid.hypervisorPresent = true;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, hypervisorBitReceipt),
    "ERR_EVIDENCE_CONFLATION",
  );
});

test("KOTOBA-296 fail-closed: rejects logicalSectorBytes !== 512 (4Kn disk refusal)", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const fourKn = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.storage.logicalSectorBytes = 4096;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, fourKn),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
});

test("KOTOBA-296 / AGENTS.md fail-closed: rejects Otehon runtime fallback and retired awai-vm-linux premise", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const otehonFallbackPhysical = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.runtimeFallbackToLineageOs = true;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, otehonFallbackPhysical),
    "ERR_OTEHON_RUNTIME_FALLBACK",
  );

  const noAospFalse = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.noAospRuntimeFallback = false;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, noAospFalse),
    "ERR_OTEHON_RUNTIME_FALLBACK",
  );

  const linuxVmPhysical = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.vmKind = "awai-vm-linux";
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, linuxVmPhysical),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );

  const linuxVmCuttlefish: CuttlefishDiffReceiptInput = {
    vmKind: "awai-vm-linux",
    otehonOracle: {
      repository: "network-awai/awai-os",
      lineageosVersion: "24.0",
      androidVersion: "17",
      manifestCommit: "913c6baa",
      vmKind: "awai-vm-linux",
      oracleOnline: true,
    },
    surfaces: [],
  };
  expectGuardError(
    () => evaluateCuttlefishDiff(bundle, linuxVmCuttlefish, false),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
});

test("KOTOBA-1036 fail-closed: rejects missing third-party readback, self-attestation, and digest mismatch", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const missingReadback = buildValidPhysicalReceipt(bundle, {
    mutateAfterDigest: (r) => {
      r.thirdPartyReadback = null;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, missingReadback),
    "ERR_THIRD_PARTY_READBACK_REQUIRED",
  );

  const selfAttested = buildValidPhysicalReceipt(bundle, {
    mutateAfterDigest: (r) => {
      r.thirdPartyReadback!.verifierId = r.thirdPartyReadback!.executorId;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, selfAttested),
    "ERR_THIRD_PARTY_SELF_ATTESTATION",
  );

  const tamperedDigest = buildValidPhysicalReceipt(bundle, {
    mutateAfterDigest: (r) => {
      r.thirdPartyReadback!.receiptDigestSha256 = "0".repeat(64);
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, tamperedDigest),
    "ERR_THIRD_PARTY_DIGEST_MISMATCH",
  );
});

test("KOTOBA-1036 fail-closed: rejects scorecard weights summing != 100 and incomplete row sets", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const badWeightSum = buildValidPhysicalReceipt(bundle, {
    rowTransform: (row) => (row.id === "A1" ? { ...row, weight: 4 } : row),
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, badWeightSum),
    "ERR_SCORECARD_WEIGHT_SUM",
  );

  const missingRow = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      // Remove I8 (weight 1) and add 1 to I7 so sum stays 100, isolating row-count check
      r.scorecard.rows = r.scorecard.rows.filter((x) => x.id !== "I8");
      const i7 = r.scorecard.rows.find((x) => x.id === "I7")!;
      i7.weight += 1;
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, missingRow),
    "ERR_SCORECARD_ROWS_INCOMPLETE",
  );
});

test("KOTOBA-1036 fail-closed: rejects SMBIOS UUID, CPUID, 14-part GPT, Yellow Carp blob, and Secure Boot mismatches", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);

  const badUuid = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.smbiosUuid = "00000000-0000-0000-0000-000000000000";
    },
  });
  expectGuardError(() => evaluatePhysicalP5Verify(bundle, badUuid), "ERR_SMBIOS_UUID_MISMATCH");

  const badCpuid = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.cpuid.model = 99;
    },
  });
  expectGuardError(() => evaluatePhysicalP5Verify(bundle, badCpuid), "ERR_CPUID_MISMATCH");

  const missingPartition = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.storage.gpt.partitions.pop();
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, missingPartition),
    "ERR_GPT_LAYOUT_MISMATCH",
  );

  const missingBlob = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.gpu.loadedFirmwareBlobs.pop();
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, missingBlob),
    "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
  );

  const missingSbKey = buildValidPhysicalReceipt(bundle, {
    mutateBeforeDigest: (r) => {
      r.hardware.firmware.enrolledKeys = ["PK-v1", "KEK-v1", "db-v1"];
    },
  });
  expectGuardError(
    () => evaluatePhysicalP5Verify(bundle, missingSbKey),
    "ERR_SECURE_BOOT_KEY_MISMATCH",
  );
});

test("fail-closed CLI parser & subprocess reject prohibited flags and verify qemu-mimic --dry-run end-to-end", () => {
  const cliRejections: Array<{ args: string[]; code: string }> = [
    { args: ["--mode", "unknown"], code: "ERR_UNKNOWN_MODE" },
    { args: ["--mode", "qemu-mimic", "--vm-kind", "awai-vm-linux"], code: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--mode", "cuttlefish-diff", "--linux-vm"], code: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--mode", "qemu-mimic", "--allow-otehon-fallback"], code: "ERR_OTEHON_RUNTIME_FALLBACK" },
    { args: ["--mode", "qemu-mimic", "--count-qemu-as-physical"], code: "ERR_EVIDENCE_CONFLATION" },
    { args: ["--mode", "physical-p5-verify"], code: "ERR_PHYSICAL_RECEIPT_REQUIRED" },
  ];

  for (const tc of cliRejections) {
    let failed = false;
    try {
      execFileSync(process.execPath, [HARNESS_PATH, ...tc.args], {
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
    assert.equal(failed, true, `CLI must exit 2 for ${tc.args.join(" ")}`);
  }

  // Unit check parseCliArgs directly
  assert.deepEqual(parseCliArgs(["--mode", "qemu-mimic", "--dry-run"]), {
    mode: "qemu-mimic",
    dryRun: true,
    receiptPath: null,
    outPath: null,
  });

  // Positive CLI subprocess: qemu-mimic --dry-run
  const stdout = execFileSync(process.execPath, [HARNESS_PATH, "--mode", "qemu-mimic", "--dry-run"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  const parsedOut = JSON.parse(stdout) as {
    evidenceLevel: string;
    physicalScorePct: number;
    physicalAcceptanceClaimed: boolean;
    receiptCid: string;
  };
  assert.equal(parsedOut.evidenceLevel, "qemu");
  assert.equal(parsedOut.physicalScorePct, 0);
  assert.equal(parsedOut.physicalAcceptanceClaimed, false);
  assert.match(parsedOut.receiptCid, /^bafyrei[a-z2-7]{52}$/);

  // CLI subprocess: passing a qemu receipt file to --mode physical-p5-verify must exit 2 ERR_EVIDENCE_CONFLATION
  const tmpDir = mkdtempSync(join(tmpdir(), "p5-7735hs-test-"));
  try {
    const bundle = loadAndValidateDistributionProfile(REPO_ROOT);
    const qemuFake = buildValidPhysicalReceipt(bundle, {
      mutateBeforeDigest: (r) => {
        r.evidenceLevel = "qemu";
      },
    });
    const receiptFile = join(tmpDir, "qemu-receipt.json");
    writeFileSync(receiptFile, JSON.stringify(qemuFake, null, 2), "utf8");

    let failed = false;
    try {
      execFileSync(
        process.execPath,
        [HARNESS_PATH, "--mode", "physical-p5-verify", "--receipt", receiptFile],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
    } catch (err: unknown) {
      failed = true;
      const e = err as { status: number; stderr: string };
      assert.equal(e.status, 2);
      const parsed = JSON.parse(e.stderr.trim()) as { ok: boolean; errorCode: string };
      assert.equal(parsed.ok, false);
      assert.equal(parsed.errorCode, "ERR_EVIDENCE_CONFLATION");
    }
    assert.equal(failed, true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
