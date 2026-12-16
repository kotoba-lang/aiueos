import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  ALLOWED_GAD_CUTTLEFISH_SERIAL,
  AOSP_DEX_ART_VM_OPCODES,
  EXPECTED_CUTTLEFISH_DEVICE,
  EXPECTED_CUTTLEFISH_RELEASE,
  REMOTE_SYSTEM_APK_PATH,
  ZYGOTE_ART_ORACLE_RECEIPT_CID_TYPE,
  ZYGOTE_ART_ORACLE_RECEIPT_SCHEMA,
  ZYGOTE_ART_ORACLE_SURFACE_IDS,
  ZygoteArtOracleError,
  assertAllowedCuttlefishAdbTarget,
  assertForbiddenTokensAbsentFromZygoteArtReceipt,
  assembleDex035MainClass,
  buildCanonicalDexDifferentialCases,
  buildSyntheticApkWithSigBlockV2V3,
  evaluateAospDexArtVm,
  inspectApkZipAndSigningBlock,
  parseElf64Header,
  parseJ1ZygoteTopologyEvidence,
  parseZygoteArtOracleCliArgs,
  runZygoteArtDexOracleVerification,
  verifyApkSigningBlockV2V3Policy,
  verifyZygoteArtDexOracleReceipt,
  verifyZygoteForkPrivilegeDrop,
  type LiveZygoteArtCollectorFn,
  type LiveZygoteArtSnapshot,
  type ZygoteArtOracleReceiptOutput,
} from "./verify-zygote-art-dex-oracle.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const GATE_J_SCRIPT = resolve(REPO_ROOT, "tools/verify-zygote-art-dex-oracle.mts");
const COMMITTED_GATE_J_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-zygote-art-oracle-20261216.json",
);

function assertGateJError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof ZygoteArtOracleError,
      `Expected ZygoteArtOracleError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

function buildSyntheticElf64X8664Header(overrides?: { machine?: number; elfClass?: number }): Buffer {
  const buf = Buffer.alloc(64);
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = overrides?.elfClass ?? 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(overrides?.machine ?? 62, 18); // EM_X86_64
  return buf;
}

function buildSyntheticLiveCollector(
  mutator?: (snap: LiveZygoteArtSnapshot) => void,
): LiveZygoteArtCollectorFn {
  return ({ sshHost, serial, positiveCases, negativeCases }) => {
    const appProcHdr = buildSyntheticElf64X8664Header();
    const apkBytes = buildSyntheticApkWithSigBlockV2V3({ includeV2: true, includeV3: true });
    const pmPackages = [
      "package:com.android.systemui",
      "package:com.android.webview",
      "package:com.android.bookmarkprovider",
      ...Array.from({ length: 55 }, (_, i) => `package:com.example.synthetic.pkg${i}`),
    ].join("\n");

    const snap: LiveZygoteArtSnapshot = {
      sshHost,
      serial,
      productDevice: EXPECTED_CUTTLEFISH_DEVICE,
      buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      buildFingerprint:
        "generic/aosp_cf_x86_64_only_phone/vsoc_x86_64_only:17/CP4A.261205.010/eng:userdebug/test-keys",
      psRaw: [
        "  PID  PPID USER           NAME",
        "  612     1 root           zygote64",
        "  862   612 system         system_server",
        " 1235   612 webview_zygote webview_zygote",
      ].join("\n"),
      appProcess64HeaderBytes: new Uint8Array(appProcHdr),
      appProcess64ByteLength: 51616,
      appProcess64Sha256: createHash("sha256").update(appProcHdr).digest("hex"),
      dalvikvmVersionOutput: "ART version 2.1.0 x86_64",
      pmPackagesRaw: pmPackages,
      systemApkBytes: apkBytes,
      systemApkPath: REMOTE_SYSTEM_APK_PATH,
      positiveExecutions: positiveCases.map((pos) => ({
        caseId: pos.caseId,
        result: {
          exitCode: 0,
          stdout: `${pos.expectedStdout}\n`,
          stderr: "",
        },
      })),
      negativeExecutions: negativeCases.map((neg) => ({
        caseId: neg.caseId,
        result: {
          exitCode: 1,
          stdout: "",
          stderr: `Failed to verify ${neg.caseId}: ${neg.expectedErrorCode}`,
        },
      })),
      cleanupVerifiedAbsent: true,
    };

    if (mutator) mutator(snap);
    return snap;
  };
}

test("Pure-TS DEX 035 assembler and 16-opcode aosp_dex_art_vm verify 5 positive and 4 negative differential cases", () => {
  assert.equal(AOSP_DEX_ART_VM_OPCODES.length, 16);
  const { positiveCases, negativeCases } = buildCanonicalDexDifferentialCases();
  assert.ok(positiveCases.length >= 4);
  assert.ok(negativeCases.length >= 3);

  for (const pos of positiveCases) {
    const res = evaluateAospDexArtVm(pos.dexBytes);
    assert.equal(res.stdout.trim(), pos.expectedStdout);
    assert.equal(res.resultValue, pos.expectedResult);
    assert.ok(res.stepsExecuted > 0);
  }

  for (const neg of negativeCases) {
    assertGateJError(() => evaluateAospDexArtVm(neg.dexBytes), neg.expectedErrorCode);
  }

  // Verify DEX file magic and header size directly on assembled binary
  const sample = assembleDex035MainClass({ registersSize: 6, insns: [0x000e] });
  assert.equal(Buffer.from(sample.subarray(0, 8)).toString("binary"), "dex\n035\0");
  assert.equal(new DataView(sample.buffer).getUint32(36, true), 0x70);
});

test("Gate J dry-run produces reproducible DAG-CBOR CIDv1 receipt offline with 14 negative self-checks", () => {
  const run1 = runZygoteArtDexOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });
  const run2 = runZygoteArtDexOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, ZYGOTE_ART_ORACLE_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, ZYGOTE_ART_ORACLE_RECEIPT_CID_TYPE);
  assert.equal(run1.mode, "dry-run");
  assert.equal(run1.evidenceLevel, "cuttlefish");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.aospDexVmBaseline.opcodeCount, 16);
  assert.equal(run1.aospDexVmBaseline.dryRunPositiveCaseCount, 5);
  assert.equal(run1.aospDexVmBaseline.dryRunNegativeCaseCount, 4);
  assert.equal(run1.liveExecution.executed, false);
  assert.equal(run1.negativeSelfChecks.allPassed, true);
  assert.equal(run1.negativeSelfChecks.count, 14);

  const verified = verifyZygoteArtDexOracleReceipt(run1, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: false,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.physicalScorePct, 0);

  // Dry-run receipt MUST fail if live execution is required
  assertGateJError(
    () =>
      verifyZygoteArtDexOracleReceipt(run1, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("Gate J live-gad-cuttlefish mode with liveCollectorOverride verifies J1/J2/J3 and detects parity/cleanup/tamper failures", () => {
  const receipt = runZygoteArtDexOracleVerification({
    repoRoot: REPO_ROOT,
    mode: "live-gad-cuttlefish",
    liveCollectorOverride: buildSyntheticLiveCollector(),
  });

  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.executed, true);
  assert.equal(receipt.liveExecution.status, "live-cuttlefish-zygote-art-dex-verified");
  assert.deepEqual(receipt.liveExecution.verifiedSurfaceIds, [...ZYGOTE_ART_ORACLE_SURFACE_IDS]);
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.zygote64Pid, 612);
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.systemServerPpid, 612);
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.appProcess64ElfMachine, 62);
  assert.equal(receipt.liveExecution.j2DalvikVmDifferential?.positiveCaseCount, 5);
  assert.equal(receipt.liveExecution.j2DalvikVmDifferential?.negativeCaseCount, 4);
  assert.equal(receipt.liveExecution.j2DalvikVmDifferential?.cleanupVerifiedAbsent, true);
  assert.equal(receipt.liveExecution.j3PmAndApkSigning?.liveSystemApk.hasV2Scheme, true);
  assert.equal(receipt.liveExecution.j3PmAndApkSigning?.liveSystemApk.hasV3Scheme, true);
  assert.equal(receipt.summary.dalvikVmPositiveParityCount, 5);
  assert.equal(receipt.summary.dalvikVmNegativeRefusedCount, 4);
  assert.equal(receipt.summary.remoteTmpCleanupVerified, true);

  const verified = verifyZygoteArtDexOracleReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.dalvikVmPositiveParityCount, 5);
  assert.equal(verified.dalvikVmNegativeRefusedCount, 4);

  // Fail closed on positive parity mismatch
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((snap) => {
          snap.positiveExecutions[0].result.stdout = "AIUEOS_DEX_RES=999999\n";
        }),
      }),
    "ERR_DALVIKVM_PARITY_MISMATCH",
  );

  // Fail closed when negative DEX case is not refused
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((snap) => {
          snap.negativeExecutions[0].result.exitCode = 0;
        }),
      }),
    "ERR_DALVIKVM_NEGATIVE_NOT_REFUSED",
  );

  // Fail closed when cleanupVerifiedAbsent is false
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((snap) => {
          snap.cleanupVerifiedAbsent = false;
        }),
      }),
    "ERR_REMOTE_TMP_CLEANUP_FAILED",
  );

  // Post-seal tamper fails closed
  const tampered = structuredClone(receipt);
  tampered.note = "tampered note after sealing";
  assertGateJError(
    () =>
      verifyZygoteArtDexOracleReceipt(tampered, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("Gate J fail-closed negative guards reject forbidden serial/device/release, Zygote privilege violations, APK v1-only, and KOTOBA-296 promotion", () => {
  // 1. Target lock
  assertGateJError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp",
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateJError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: "Generic_x86_64",
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_CUTTLEFISH_DEVICE_MISMATCH",
  );
  assertGateJError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: "16",
      }),
    "ERR_CUTTLEFISH_RELEASE_MISMATCH",
  );

  // 2. Zygote CoW fork privilege drop & ELF64 checks
  assertGateJError(
    () =>
      verifyZygoteForkPrivilegeDrop({
        parentUid: 0,
        childUid: 1000,
        parentCaps: ["CAP_SETUID"],
        childCaps: [],
        rawHostHandles: 0,
      }),
    "ERR_ZYGOTE_APP_UID_PRIVILEGED",
  );
  assertGateJError(
    () =>
      verifyZygoteForkPrivilegeDrop({
        parentUid: 0,
        childUid: 10124,
        parentCaps: ["CAP_SETUID"],
        childCaps: ["CAP_SYS_ADMIN"],
        rawHostHandles: 0,
      }),
    "ERR_ZYGOTE_CAPABILITY_ESCALATION",
  );
  assertGateJError(
    () =>
      verifyZygoteForkPrivilegeDrop({
        parentUid: 0,
        childUid: 10124,
        parentCaps: ["CAP_SETUID"],
        childCaps: [],
        rawHostHandles: 1,
      }),
    "ERR_ZYGOTE_HOST_HANDLE_LEAK",
  );
  assertGateJError(
    () => parseElf64Header(buildSyntheticElf64X8664Header({ machine: 183 })),
    "ERR_APP_PROCESS_ELF_INVALID",
  );
  assertGateJError(
    () =>
      parseJ1ZygoteTopologyEvidence({
        psRaw: "612 200 root zygote64\n862 612 system system_server\n",
        appProcess64HeaderBytes: buildSyntheticElf64X8664Header(),
        appProcess64ByteLength: 51616,
        appProcess64Sha256: "0".repeat(64),
      }),
    "ERR_ZYGOTE_TOPOLOGY_INVALID",
  );

  // 3. APK Signing Block v2/v3 policy checks
  const v1Only = buildSyntheticApkWithSigBlockV2V3({ includeV2: false, includeV3: false });
  assertGateJError(
    () => inspectApkZipAndSigningBlock(v1Only, "v1-only.apk"),
    "ERR_APK_V1_ONLY_REFUSED",
  );
  const badMagic = buildSyntheticApkWithSigBlockV2V3({ magic: "APK Sig Block 99" });
  assertGateJError(
    () => inspectApkZipAndSigningBlock(badMagic, "bad-magic.apk"),
    "ERR_APK_SIG_BLOCK_INVALID_MAGIC",
  );
  const badSize = buildSyntheticApkWithSigBlockV2V3({ endSizeDelta: 4n });
  assertGateJError(
    () => inspectApkZipAndSigningBlock(badSize, "bad-size.apk"),
    "ERR_APK_SIG_BLOCK_SIZE_MISMATCH",
  );
  const validApk = buildSyntheticApkWithSigBlockV2V3({ includeV2: true, includeV3: true });
  assertGateJError(
    () =>
      verifyApkSigningBlockV2V3Policy({
        apkBytes: validApk,
        apkPath: "downgrade.apk",
        signerGeneration: 1,
        minAcceptedSignerGeneration: 2,
      }),
    "ERR_APK_SIGNER_DOWNGRADE_REFUSED",
  );

  // 4. KOTOBA-296 & ADR-0011 & 512e & forbidden tokens
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        requestedPhysicalScorePct: 10,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        strictHardwareVerifiedOverride: true,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        vmKindOverride: "awai-vm-linux",
      }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateJError(
    () =>
      runZygoteArtDexOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        logicalSectorBytesOverride: 4096,
      }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
  assertGateJError(
    () => assertForbiddenTokensAbsentFromZygoteArtReceipt({ host: "7735hs-609d34" }),
    "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
  );
});

test("Gate J CLI parser & subprocess E2E reject prohibited flags and round-trip --mode dry-run", () => {
  assertGateJError(
    () => parseZygoteArtOracleCliArgs(["--serial", "adb-LXYMQR720265220-x"]),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateJError(
    () => parseZygoteArtOracleCliArgs(["--physical-score-pct", "10"]),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateJError(
    () => parseZygoteArtOracleCliArgs(["--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateJError(
    () => parseZygoteArtOracleCliArgs(["--ssh-host", "7735hs-609d34"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );
  assertGateJError(
    () => parseZygoteArtOracleCliArgs(["--unknown-flag"]),
    "ERR_UNKNOWN_FLAG",
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-gate-j-test-"));
  try {
    const outFile = join(tmpDir, "gate-j-dry.json");
    const stdout = execFileSync(
      process.execPath,
      [GATE_J_SCRIPT, "--mode", "dry-run", "--write", outFile],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(stdout) as ZygoteArtOracleReceiptOutput;
    assert.equal(parsed.mode, "dry-run");
    assert.equal(parsed.physicalScorePct, 0);

    const verifyOut = execFileSync(process.execPath, [GATE_J_SCRIPT, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyOut) as { verified: boolean; receiptCid: string };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, parsed.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  let errCode = "";
  try {
    execFileSync(
      process.execPath,
      [GATE_J_SCRIPT, "--serial", "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    errCode = (JSON.parse(stderr) as { errorCode: string }).errorCode;
  }
  assert.equal(errCode, "ERR_FORBIDDEN_ADB_SERIAL");
});

test("committed Gate J live Cuttlefish Zygote/ART/DEX/APK receipt passes CIDv1, parity, cleanup, and KOTOBA-296 checks", () => {
  const raw = readFileSync(COMMITTED_GATE_J_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromZygoteArtReceipt(raw);
  const receipt = JSON.parse(raw) as ZygoteArtOracleReceiptOutput;

  const verified = verifyZygoteArtDexOracleReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.ok(verified.dalvikVmPositiveParityCount >= 4);
  assert.ok(verified.dalvikVmNegativeRefusedCount >= 3);
  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.targetIdentity?.serial, "127.0.0.1:6520");
  assert.equal(receipt.liveExecution.targetIdentity?.productDevice, "vsoc_x86_64_only");
  assert.equal(receipt.liveExecution.targetIdentity?.buildRelease, "17");
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.zygote64User, "root");
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.zygote64Ppid, 1);
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.systemServerUser, "system");
  assert.equal(receipt.liveExecution.j1ZygoteTopology?.appProcess64ElfMachine, 62);
  assert.equal(receipt.liveExecution.j2DalvikVmDifferential?.cleanupVerifiedAbsent, true);
  assert.equal(receipt.liveExecution.j3PmAndApkSigning?.liveSystemApk.hasV2Scheme, true);
  assert.equal(receipt.liveExecution.j3PmAndApkSigning?.liveSystemApk.hasV3Scheme, true);
});
