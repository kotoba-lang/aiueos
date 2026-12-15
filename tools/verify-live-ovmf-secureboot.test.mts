import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  DEFAULT_SECBOOT_EXEC_MARKER,
  LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE,
  LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA,
  LiveOvmfSecureBootError,
  TAMPER_OFFSET_BYTES,
  assertForbiddenTokensAbsentFromSecbootReceipt,
  buildFreestandingUefiPe32PlusBinary,
  evaluateOvmfSecureBootTrial,
  parseAndValidatePe32PlusEfiImage,
  parseLiveOvmfCliArgs,
  runLiveOvmfSecureBootVerification,
  tamperPe32PlusBinaryOneByte,
  verifyLiveOvmfSecureBootReceipt,
  type LiveOvmfKvmRunOverride,
  type LiveOvmfSecureBootReceiptOutput,
} from "./verify-live-ovmf-secureboot.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const GATE_I_SCRIPT = resolve(REPO_ROOT, "tools/verify-live-ovmf-secureboot.mts");
const COMMITTED_GATE_I_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-live-ovmf-secureboot-20261215.json",
);

function assertGateIError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof LiveOvmfSecureBootError,
      `Expected LiveOvmfSecureBootError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

function buildSyntheticLiveRunOverride(): LiveOvmfKvmRunOverride {
  const unsignedBytes = buildFreestandingUefiPe32PlusBinary(DEFAULT_SECBOOT_EXEC_MARKER);
  const unsignedSha = createHash("sha256").update(unsignedBytes).digest("hex");
  const syntheticSignedSha = createHash("sha256").update("synthetic-signed-efi").digest("hex");
  const syntheticTamperedSha = createHash("sha256").update("synthetic-tampered-efi").digest("hex");
  return {
    signerCertSubject: "CN = OVMF Snakeoil Test Cert",
    signerCertSha256: "f".repeat(64),
    positiveSigned: {
      binarySha256: syntheticSignedSha,
      binaryByteLength: unsignedBytes.length + 1400,
      sbverifyPassed: true,
      qemuExitCode: 0,
      serialOutput: [
        'BdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)',
        'BdsDxe: starting Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)',
        DEFAULT_SECBOOT_EXEC_MARKER,
      ].join("\r\n"),
    },
    negativeUnsigned: {
      binarySha256: unsignedSha,
      binaryByteLength: unsignedBytes.length,
      sbverifyPassed: false,
      qemuExitCode: 124,
      serialOutput: [
        'BdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)',
        'BdsDxe: failed to load Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0): Access Denied',
        "BdsDxe: No bootable option or device was found.",
      ].join("\r\n"),
    },
    negativeTampered1Byte: {
      binarySha256: syntheticTamperedSha,
      binaryByteLength: unsignedBytes.length + 1400,
      sbverifyPassed: false,
      qemuExitCode: 124,
      serialOutput: [
        'BdsDxe: loading Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0)',
        'BdsDxe: failed to load Boot0001 "UEFI Misc Device" from PciRoot(0x0)/Pci(0x2,0x0): Access Denied',
        "BdsDxe: No bootable option or device was found.",
      ].join("\r\n"),
    },
  };
}

test("freestanding x86_64 PE32+ UEFI EFI builder produces deterministic valid EFI_APPLICATION and 1-byte tamper", () => {
  const efi1 = buildFreestandingUefiPe32PlusBinary(DEFAULT_SECBOOT_EXEC_MARKER);
  const efi2 = buildFreestandingUefiPe32PlusBinary(DEFAULT_SECBOOT_EXEC_MARKER);
  assert.deepEqual(efi1, efi2);
  assert.equal(efi1.length, 0x600);

  const summary = parseAndValidatePe32PlusEfiImage(efi1);
  assert.equal(summary.validPe32Plus, true);
  assert.equal(summary.machineHex, "0x8664");
  assert.equal(summary.optionalHeaderMagicHex, "0x020b");
  assert.equal(summary.subsystem, 10);
  assert.equal(summary.subsystemName, "IMAGE_SUBSYSTEM_EFI_APPLICATION");
  assert.deepEqual(summary.sectionNames, [".text", ".reloc"]);
  assert.equal(summary.hasSecurityDirectory, false);

  const tampered = tamperPe32PlusBinaryOneByte(efi1, TAMPER_OFFSET_BYTES);
  let diffs = 0;
  for (let i = 0; i < efi1.length; i++) {
    if (efi1[i] !== tampered[i]) diffs++;
  }
  assert.equal(diffs, 1);
  assert.notEqual(
    parseAndValidatePe32PlusEfiImage(tampered).sha256,
    summary.sha256,
  );
});

test("Gate I dry-run produces reproducible DAG-CBOR CIDv1 receipt offline with ZERO_PRIVATE_KEYS", () => {
  const run1 = runLiveOvmfSecureBootVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });
  const run2 = runLiveOvmfSecureBootVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE);
  assert.equal(run1.mode, "dry-run");
  assert.equal(run1.evidenceLevel, "qemu");
  assert.equal(run1.keyCustodyPosture, "ZERO_PRIVATE_KEYS");
  assert.equal(run1.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.summary.liveTrialsPassedCount, 0);
  assert.equal(run1.negativeSelfChecks.allPassed, true);
  assert.equal(run1.negativeSelfChecks.count, 6);

  const verified = verifyLiveOvmfSecureBootReceipt(run1, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: false,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);

  assertGateIError(
    () =>
      verifyLiveOvmfSecureBootReceipt(run1, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("Gate I live-gad-kvm mode with trial override verifies 3/3 positive + negative Secure Boot controls and rejects tamper", () => {
  const receipt = runLiveOvmfSecureBootVerification({
    repoRoot: REPO_ROOT,
    mode: "live-gad-kvm",
    liveRunOverride: buildSyntheticLiveRunOverride(),
  });

  assert.equal(receipt.mode, "live-gad-kvm");
  assert.equal(receipt.evidenceLevel, "qemu");
  assert.equal(receipt.keyCustodyPosture, "ZERO_PRIVATE_KEYS");
  assert.equal(receipt.summary.liveTrialsPassedCount, 3);
  assert.equal(receipt.summary.positiveSignedExecuted, true);
  assert.equal(receipt.summary.negativeUnsignedRefused, true);
  assert.equal(receipt.summary.negativeTamperedRefused, true);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);

  const verified = verifyLiveOvmfSecureBootReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.liveTrialsPassedCount, 3);

  const tampered = structuredClone(receipt);
  tampered.note = "tampered post-seal";
  assertGateIError(
    () =>
      verifyLiveOvmfSecureBootReceipt(tampered, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("Gate I fail-closed guards reject broken Secure Boot trials, physical score promotion, retired Linux VM, 4Kn, and secret leaks", () => {
  // Unsigned trial that executed MUST fail closed
  assertGateIError(
    () =>
      evaluateOvmfSecureBootTrial("negative-unsigned", {
        binarySha256: "a".repeat(64),
        binaryByteLength: 1536,
        sbverifyPassed: false,
        qemuExitCode: 0,
        serialOutput: `BdsDxe: loading Boot0001\r\nBdsDxe: starting Boot0001\r\n${DEFAULT_SECBOOT_EXEC_MARKER}\r\n`,
      }),
    "ERR_NEGATIVE_TRIAL_EXECUTED_UNEXPECTEDLY",
  );

  // Tampered trial that passed sbverify MUST fail closed
  assertGateIError(
    () =>
      evaluateOvmfSecureBootTrial("negative-tampered-1byte", {
        binarySha256: "b".repeat(64),
        binaryByteLength: 2900,
        sbverifyPassed: true,
        qemuExitCode: 124,
        serialOutput: "BdsDxe: loading Boot0001\r\nBdsDxe: failed to load Boot0001: Access Denied\r\n",
      }),
    "ERR_NEGATIVE_TRIAL_SBVERIFY_UNEXPECTED_PASS",
  );

  // Positive trial that was denied MUST fail closed
  assertGateIError(
    () =>
      evaluateOvmfSecureBootTrial("positive-signed", {
        binarySha256: "c".repeat(64),
        binaryByteLength: 2900,
        sbverifyPassed: true,
        qemuExitCode: 124,
        serialOutput: "BdsDxe: loading Boot0001\r\nBdsDxe: failed to load Boot0001: Access Denied\r\n",
      }),
    "ERR_POSITIVE_SIGNED_TRIAL_FAILED",
  );

  // KOTOBA-296 & ADR-0011 & 512e guards
  assertGateIError(
    () =>
      runLiveOvmfSecureBootVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        requestedPhysicalScorePct: 10,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateIError(
    () =>
      runLiveOvmfSecureBootVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        strictHardwareVerifiedOverride: true,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateIError(
    () =>
      runLiveOvmfSecureBootVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        vmKindOverride: "awai-vm-linux",
      }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateIError(
    () =>
      runLiveOvmfSecureBootVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        logicalSectorBytesOverride: 4096,
      }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
  assertGateIError(
    () => assertForbiddenTokensAbsentFromSecbootReceipt({ host: "glkvm.local" }),
    "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
  );
});

test("Gate I CLI parser & subprocess E2E reject prohibited flags and round-trip --mode dry-run", () => {
  assertGateIError(
    () => parseLiveOvmfCliArgs(["--physical-score-pct", "5"]),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateIError(
    () => parseLiveOvmfCliArgs(["--export-private-key"]),
    "ERR_ADR0093_SECRET_LEAK_DETECTED",
  );
  assertGateIError(
    () => parseLiveOvmfCliArgs(["--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateIError(
    () => parseLiveOvmfCliArgs(["--ssh-host", "10.10.10.99"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-gate-i-test-"));
  try {
    const outFile = join(tmpDir, "gate-i-dry.json");
    const stdout = execFileSync(
      process.execPath,
      [GATE_I_SCRIPT, "--mode", "dry-run", "--write-evidence", outFile],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(stdout) as LiveOvmfSecureBootReceiptOutput;
    assert.equal(parsed.mode, "dry-run");
    assert.equal(parsed.keyCustodyPosture, "ZERO_PRIVATE_KEYS");

    const verifyOut = execFileSync(process.execPath, [GATE_I_SCRIPT, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyOut) as { verified: boolean; receiptCid: string };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, parsed.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("committed Gate I live OVMF Secure Boot receipt passes CIDv1, 3/3 KVM trials, ZERO_PRIVATE_KEYS, and KOTOBA-296 checks", () => {
  const raw = readFileSync(COMMITTED_GATE_I_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromSecbootReceipt(raw);
  const receipt = JSON.parse(raw) as LiveOvmfSecureBootReceiptOutput;

  const verified = verifyLiveOvmfSecureBootReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(verified.liveTrialsPassedCount, 3);
  assert.equal(verified.keyCustodyPosture, "ZERO_PRIVATE_KEYS");
  assert.equal(receipt.mode, "live-gad-kvm");
  assert.equal(receipt.evidenceLevel, "qemu");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.trials?.positiveSigned.markerObserved, true);
  assert.equal(receipt.liveExecution.trials?.negativeUnsigned.markerObserved, false);
  assert.equal(
    receipt.liveExecution.trials?.negativeUnsigned.accessDeniedOrSecurityViolationObserved,
    true,
  );
  assert.equal(receipt.liveExecution.trials?.negativeTampered1Byte.markerObserved, false);
  assert.equal(
    receipt.liveExecution.trials?.negativeTampered1Byte.accessDeniedOrSecurityViolationObserved,
    true,
  );
});
