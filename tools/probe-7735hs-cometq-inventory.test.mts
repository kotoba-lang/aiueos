import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  COMETQ_INVENTORY_RECEIPT_CID_TYPE,
  COMETQ_INVENTORY_RECEIPT_SCHEMA,
  CometQInventoryError,
  EXPECTED_7735HS_ABI,
  EXPECTED_7735HS_DEVICE_CLASS,
  EXPECTED_7735HS_DEVICE_ID,
  assertForbiddenTokensAbsentFromInventoryReceipt,
  evaluateCometQDeviceAccessRule8,
  evaluateOwned7735hsRule1PreFlight,
  parseCometQInventoryCliArgs,
  runCometQInventoryPreFlight,
  verifyCometQInventoryReceipt,
  type CometQInventoryReceiptOutput,
  type CometQNetworkReachabilitySnapshot,
  type Owned7735hsRule1PreFlightInput,
} from "./probe-7735hs-cometq-inventory.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const PROBE_SCRIPT = resolve(REPO_ROOT, "tools/probe-7735hs-cometq-inventory.mts");
const COMMITTED_INVENTORY_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-cometq-inventory-20261229.json",
);
const LEGACY_INVENTORY_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-cometq-inventory-20261216.json",
);

function assertInventoryError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof CometQInventoryError,
      `Expected CometQInventoryError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

function makeValidRule1Input(now: Date): Owned7735hsRule1PreFlightInput {
  const ts = now.toISOString();
  const serialSha = "1".repeat(64);
  const imageSha = "2".repeat(64);
  return {
    operation: "os-flash",
    deviceClass: EXPECTED_7735HS_DEVICE_CLASS,
    deviceRegistryId: EXPECTED_7735HS_DEVICE_ID,
    registeredOwnedDevice: true,
    compatibilityVerified: true,
    imageSha256: imageSha,
    logicalSectorBytes: 512,
    vmKind: "awai-vm-android",
    stopConditionsDefined: true,
    stopConditions: [
      "abort-if-4kn-sector-detected",
      "abort-if-serial-or-image-hash-mismatch",
      "abort-if-rollback-unverified",
    ],
    rollbackPathVerified: true,
    targetDeviceConfirmed: true,
    permanentHardwareStateChange: false,
    personalDataRecorded: false,
    secretsLogged: false,
    mutatesPort8788: false,
    touchesGftd: false,
    observedAt: ts,
    deviceAccess: {
      channel: "comet-q",
      inventory: {
        inventoryId: EXPECTED_7735HS_DEVICE_ID,
        inventoriedAt: ts,
        serialSha256: serialSha,
        abi: EXPECTED_7735HS_ABI,
        imageSha256: imageSha,
      },
      observed: {
        serialSha256: serialSha,
        abi: EXPECTED_7735HS_ABI,
        imageSha256: imageSha,
      },
      observedAt: ts,
      secretsLogged: false,
      mutatesPort8788: false,
      touchesGftd: false,
    },
  };
}

test("Rule (1) and Rule (8) evaluators admit valid inventory mock (proposal-only, physicalScorePct=0) and reject every missing/mismatched invariant fail-closed", () => {
  const now = new Date("2026-12-16T06:00:00.000Z");

  // 1. Positive valid-inventory mock
  const validInput = makeValidRule1Input(now);
  const posEval = evaluateOwned7735hsRule1PreFlight(validInput, now);
  assert.equal(posEval.decision, "agent-autonomous-execute");
  assert.equal(posEval.rule1Decision, "agent-autonomous-execute");
  assert.equal(posEval.rule8Decision, "agent-autonomous-execute");
  assert.equal(posEval.admissibleForPhysicalFlash, true);
  assert.equal(posEval.status, "preflight-admissible-proposal-only");
  assert.equal(posEval.authority, "assessment-only");
  assert.equal(posEval.proposalOnly, true);
  assert.equal(posEval.physicalScorePct, 0);
  assert.equal(posEval.strictHardwareVerified, false);
  assert.equal(posEval.requiresOwnerPhysicalGate, true);
  assert.equal(posEval.missingOrUnverifiedFields.length, 0);

  // Also test lab-lan channel when onLabLan=true
  const labLan = makeValidRule1Input(now);
  labLan.deviceAccess.channel = "lab-lan";
  labLan.deviceAccess.onLabLan = true;
  assert.equal(evaluateCometQDeviceAccessRule8(labLan.deviceAccess, now).decision, "agent-autonomous-execute");

  // 2. Fail-closed rejections: missing serial, mismatched serial, wrong ABI, missing imageHash, unverified rollback, undefined stop conditions, 4Kn, Linux VM, lab-lan unreachable
  const failures: Array<{
    name: string;
    expectedCode: string;
    mutate: (i: Owned7735hsRule1PreFlightInput) => void;
    evalAt?: Date;
  }> = [
    {
      name: "missing serial",
      expectedCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      mutate: (i) => {
        i.deviceAccess.observed!.serialSha256 = null;
      },
    },
    {
      name: "mismatch serial",
      expectedCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      mutate: (i) => {
        i.deviceAccess.observed!.serialSha256 = "9".repeat(64);
      },
    },
    {
      name: "ABI arm64-v8a instead of x86_64",
      expectedCode: "ERR_INVENTORY_ABI_MISMATCH",
      mutate: (i) => {
        i.deviceAccess.observed!.abi = "arm64-v8a";
      },
    },
    {
      name: "missing imageHash",
      expectedCode: "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      mutate: (i) => {
        i.imageSha256 = null;
        i.deviceAccess.inventory!.imageSha256 = null;
      },
    },
    {
      name: "unverified rollback path",
      expectedCode: "ERR_ROLLBACK_PATH_UNVERIFIED",
      mutate: (i) => {
        i.rollbackPathVerified = false;
      },
    },
    {
      name: "undefined stop conditions",
      expectedCode: "ERR_STOP_CONDITIONS_UNDEFINED",
      mutate: (i) => {
        i.stopConditionsDefined = false;
        i.stopConditions = [];
      },
    },
    {
      name: "4Kn logical sector size",
      expectedCode: "ERR_SECTOR_SIZE_NOT_512E",
      mutate: (i) => {
        i.logicalSectorBytes = 4096;
      },
    },
    {
      name: "retired Linux VM premise",
      expectedCode: "ERR_RETIRED_LINUX_VM_PREMISE",
      mutate: (i) => {
        i.vmKind = "awai-vm-linux";
      },
    },
    {
      name: "lab-lan not reached",
      expectedCode: "ERR_LAB_LAN_UNREACHABLE",
      mutate: (i) => {
        i.deviceAccess.channel = "lab-lan";
        i.deviceAccess.onLabLan = false;
      },
    },
    {
      name: "stale observation > 30m",
      expectedCode: "ERR_STALE_INVENTORY_OBSERVATION",
      mutate: () => {},
      evalAt: new Date(now.getTime() + 1_800_001),
    },
  ];

  for (const f of failures) {
    const mutated = makeValidRule1Input(now);
    f.mutate(mutated);
    const ev = evaluateOwned7735hsRule1PreFlight(mutated, f.evalAt ?? now);
    assert.equal(ev.decision, "fail-closed-block", f.name);
    assert.equal(ev.admissibleForPhysicalFlash, false, f.name);
    assert.equal(ev.status, "blocked-unverified-inventory", f.name);
    assert.ok(ev.blockCodes.includes(f.expectedCode), `${f.name}: expected ${f.expectedCode}, got ${ev.blockCodes}`);
    assert.equal(ev.physicalScorePct, 0);
    assert.equal(ev.strictHardwareVerified, false);
    assert.equal(ev.requiresOwnerPhysicalGate, true);
  }
});

test("Comet Q dry-run and mocked live-readonly pre-flight seal reproducible DAG-CBOR CIDv1 receipts and block unverified inventory", async () => {
  const dry1 = await runCometQInventoryPreFlight({ repoRoot: REPO_ROOT, mode: "dry-run" });
  const dry2 = await runCometQInventoryPreFlight({ repoRoot: REPO_ROOT, mode: "dry-run" });

  assert.equal(dry1.receiptCid, dry2.receiptCid);
  assert.equal(dry1.dagCborSha256, dry2.dagCborSha256);
  assert.equal(dry1.dagCborByteLength, dry2.dagCborByteLength);
  assert.match(dry1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(dry1.schema, COMETQ_INVENTORY_RECEIPT_SCHEMA);
  assert.equal(dry1.receiptCidType, COMETQ_INVENTORY_RECEIPT_CID_TYPE);
  assert.equal(dry1.admissibleForPhysicalFlash, false);
  assert.equal(dry1.status, "blocked-unverified-inventory");
  assert.equal(dry1.zeroNvmeWritesConfirmed, true);
  assert.equal(dry1.zeroOsFlashingConfirmed, true);
  assert.equal(dry1.zeroSecretReadsConfirmed, true);
  assert.equal(dry1.physicalScorePct, 0);
  assert.equal(dry1.strictHardwareVerified, false);
  assert.equal(dry1.requiresOwnerPhysicalGate, true);
  assert.equal(dry1.selfChecks.allPassed, true);
  assert.equal(dry1.selfChecks.count, 10);

  const verifiedDry = verifyCometQInventoryReceipt(dry1, { repoRoot: REPO_ROOT });
  assert.equal(verifiedDry.verified, true);
  assert.equal(verifiedDry.admissibleForPhysicalFlash, false);
  assert.equal(verifiedDry.status, "blocked-unverified-inventory");

  // Mocked live-readonly probe returning reachable glkvm.local
  const fixedNow = new Date("2026-12-16T06:05:00.000Z");
  const mockLiveProbe = async ({
    hostname,
    fallbackIp,
    now,
  }: {
    hostname: string;
    fallbackIp: string;
    ports: readonly number[];
    now: Date;
  }): Promise<CometQNetworkReachabilitySnapshot> => ({
    probeExecuted: true,
    nonDestructiveTcpConnectOnly: true,
    hostname,
    fallbackIp,
    dnsLookup: { resolvedAddress: fallbackIp, error: null },
    tcpProbes: [
      { host: hostname, port: 443, reachable: true, latencyMs: 12, reason: null },
      { host: fallbackIp, port: 443, reachable: true, latencyMs: 11, reason: null },
    ],
    anyEndpointReachable: true,
    observedAt: now.toISOString(),
  });

  const liveBlocked = await runCometQInventoryPreFlight({
    repoRoot: REPO_ROOT,
    mode: "live-readonly",
    nowOverride: fixedNow,
    probeOverride: mockLiveProbe,
  });
  assert.equal(liveBlocked.networkReachability.anyEndpointReachable, true);
  assert.equal(liveBlocked.admissibleForPhysicalFlash, false);
  assert.equal(liveBlocked.status, "blocked-unverified-inventory");
  assert.ok(liveBlocked.summary.missingOrUnverifiedFieldCount > 0);
  assert.equal(verifyCometQInventoryReceipt(liveBlocked, { repoRoot: REPO_ROOT }).verified, true);

  // Mocked live-readonly with full verified inventory -> preflight-admissible-proposal-only (still 0% physical!)
  const validOverride = makeValidRule1Input(fixedNow);
  const liveAdmissible = await runCometQInventoryPreFlight({
    repoRoot: REPO_ROOT,
    mode: "live-readonly",
    nowOverride: fixedNow,
    probeOverride: mockLiveProbe,
    inventoryInputOverride: validOverride,
  });
  assert.equal(liveAdmissible.admissibleForPhysicalFlash, true);
  assert.equal(liveAdmissible.status, "preflight-admissible-proposal-only");
  assert.equal(liveAdmissible.physicalScorePct, 0);
  assert.equal(liveAdmissible.strictHardwareVerified, false);
  assert.equal(liveAdmissible.requiresOwnerPhysicalGate, true);
  assert.equal(verifyCometQInventoryReceipt(liveAdmissible, { repoRoot: REPO_ROOT }).verified, true);

  // Post-seal tamper fails closed
  const tampered = structuredClone(liveBlocked);
  tampered.admissibleForPhysicalFlash = true;
  assertInventoryError(
    () => verifyCometQInventoryReceipt(tampered, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("Comet Q CLI parser & subprocess E2E reject destructive flags, 4Kn, Linux VM, KOTOBA-296 promotion, and round-trip dry-run", () => {
  for (const destructiveFlag of ["--flash", "--os-flash", "--write-nvme", "--kvm-input", "--hid-inject", "--ssh-mutate"]) {
    assertInventoryError(
      () => parseCometQInventoryCliArgs([destructiveFlag]),
      "ERR_DESTRUCTIVE_OPERATION_FORBIDDEN",
    );
  }
  assertInventoryError(() => parseCometQInventoryCliArgs(["--4kn"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertInventoryError(
    () => parseCometQInventoryCliArgs(["--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertInventoryError(
    () => parseCometQInventoryCliArgs(["--physical-score-pct", "10"]),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertInventoryError(
    () => parseCometQInventoryCliArgs(["--unknown-flag"]),
    "ERR_UNKNOWN_FLAG",
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-cometq-inv-test-"));
  try {
    const outFile = join(tmpDir, "cometq-dry.json");
    const stdout = execFileSync(
      process.execPath,
      [PROBE_SCRIPT, "--mode", "dry-run", "--write", outFile],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(stdout) as CometQInventoryReceiptOutput;
    assert.equal(parsed.admissibleForPhysicalFlash, false);
    assert.equal(parsed.status, "blocked-unverified-inventory");

    const verifyOut = execFileSync(process.execPath, [PROBE_SCRIPT, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyOut) as {
      verified: boolean;
      receiptCid: string;
      admissibleForPhysicalFlash: boolean;
      status: string;
    };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, parsed.receiptCid);
    assert.equal(verified.admissibleForPhysicalFlash, false);
    assert.equal(verified.status, "blocked-unverified-inventory");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("committed Comet Q Rule (1)/(8) live pre-flight receipt passes CIDv1, zero-write, and blocked-unverified-inventory checks", () => {
  const raw = readFileSync(COMMITTED_INVENTORY_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromInventoryReceipt(raw);
  const receipt = JSON.parse(raw) as CometQInventoryReceiptOutput;

  const verified = verifyCometQInventoryReceipt(receipt, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(verified.admissibleForPhysicalFlash, false);
  assert.equal(verified.status, "blocked-unverified-inventory");
  assert.equal(verified.zeroNvmeWritesConfirmed, true);
  assert.equal(verified.zeroOsFlashingConfirmed, true);
  assert.equal(receipt.mode, "live-readonly");
  assert.equal(receipt.networkReachability.probeExecuted, true);
  assert.equal(receipt.networkReachability.nonDestructiveTcpConnectOnly, true);
  assert.equal(receipt.zeroSecretReadsConfirmed, true);
  assert.equal(receipt.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);

  const legacyRaw = readFileSync(LEGACY_INVENTORY_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromInventoryReceipt(legacyRaw);
  const legacyVerified = verifyCometQInventoryReceipt(
    JSON.parse(legacyRaw) as CometQInventoryReceiptOutput,
    { repoRoot: REPO_ROOT },
  );
  assert.equal(legacyVerified.verified, true);
  assert.equal(legacyVerified.status, "blocked-unverified-inventory");
});
