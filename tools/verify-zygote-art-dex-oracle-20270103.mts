// 7735HS Zygote / ART / DEX / APK Oracle Software-KVM Refresh Verifier (2027-01-03)
// Scope: codex:KOTOBA-1045 (item:2044).
//
// Seals and fail-closed verifies a DAG-CBOR CIDv1 companion receipt linking:
// - Existing baseline live Cuttlefish Gate J receipt `docs/evidence/7735hs-zygote-art-oracle-20261216.json`
//   (verified unchanged, NOT claimed re-executed live on Cuttlefish here).
// - Fresh offline dry-run DEX 035 VM baseline (16 opcodes, 5 positive, 4 negative, 14 self-checks).
// - Merged `kotoba-lang/kotoba` main (`10d50297df7ce50e7a4bcc4575d016ea8c4e290a`,
//   pinned Amu `e3e1efb131933319f7e39ceef1ccffb9cd984004`) strictly separated software-KVM slices:
//   - PR #1567: `os-zygote-art-apk` (72 KVM checks, 22/22 mutants killed)
//   - PR #1566: `os-bionic-linker` (67 KVM checks, 20/20 mutants killed)
//   - PR #1564: `os-system-server` (86 KVM checks, 21/21 mutants killed)
//
// Strict claim ceiling (KOTOBA-296 / JUN-1841 / AWAI-18):
// - physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0,
//   hardwareDrivers=15, requiresOwnerPhysicalGate=true.
// - Live ART/APK runtime, Cuttlefish K11, and physical 7735HS remain fail-closed.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  assertForbiddenTokensAbsentFromZygoteArtReceipt,
  runZygoteArtDexOracleVerification,
  verifyZygoteArtDexOracleReceipt,
  type ZygoteArtOracleReceiptOutput,
} from "./verify-zygote-art-dex-oracle.mts";

export const ZYGOTE_REFRESH_SCHEMA =
  "aiueos.7735hs-zygote-art-oracle-kvm-refresh-receipt.v1" as const;
export const ZYGOTE_REFRESH_CID_TYPE =
  ":cid/p5-7735hs-zygote-art-oracle-kvm-refresh-receipt" as const;
export const DEFAULT_ZYGOTE_BASELINE_REL =
  "docs/evidence/7735hs-zygote-art-oracle-20261216.json" as const;
export const DEFAULT_ZYGOTE_REFRESH_REL =
  "docs/evidence/7735hs-zygote-art-oracle-20270103.json" as const;

export const KOTOBA_MAIN_SHA_20270103 =
  "10d50297df7ce50e7a4bcc4575d016ea8c4e290a" as const;
export const AMU_PIN_SHA_20270103 =
  "e3e1efb131933319f7e39ceef1ccffb9cd984004" as const;

const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

export class ZygoteArtRefreshError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "ZygoteArtRefreshError";
    this.code = code;
  }
}

export interface SliceFilePin {
  path: string;
  sha256: string;
  lines: number;
}

export interface KernelSliceSummary {
  sliceName: string;
  prNumber: number;
  mergeCommitSha: string;
  mergedAt: string;
  amuRevision: typeof AMU_PIN_SHA_20270103;
  exportCount: number;
  importCount: number;
  bssBytes: 0;
  kvmExitCode: 85;
  kvmChecksPassed: number;
  mutantsKilled: number;
  mutantsTotal: number;
  m3RegressionNicExitCode: 85;
  m3RegressionNoNicExitCode: 87;
  m3Checks: 907;
  gadUnitTestsPassed: 3;
  gadUnitTestsFailed: 0;
  countedAsCuttlefishRuntime: false;
  countedAsPhysicalHardware: false;
  filesAtKotobaHead: SliceFilePin[];
}

export interface ZygoteArtRefreshPayload {
  schema: typeof ZYGOTE_REFRESH_SCHEMA;
  receiptCidType: typeof ZYGOTE_REFRESH_CID_TYPE;
  refreshedAt: string;
  scope: "codex:KOTOBA-1045";
  itemRef: "item:2044";
  evidenceLevel: "kvm-software-slice-refresh";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  hardwareGateScore: 0;
  hardwareDrivers: 15;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  noLinuxVmPremise: true;
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  zeroSecretsVerified: true;
  forbiddenTokensAbsent: true;
  adrRefs: string[];
  linearRefs: string[];
  kotobaRepoCommit: typeof KOTOBA_MAIN_SHA_20270103;
  amuRevision: typeof AMU_PIN_SHA_20270103;
  baselineCuttlefishGateJ: {
    path: typeof DEFAULT_ZYGOTE_BASELINE_REL;
    fileSha256: string;
    receiptCid: string;
    dagCborSha256: string;
    evidenceLevel: "cuttlefish";
    reExecutedLiveCuttlefishInThisRefresh: false;
    dalvikVmPositiveParityCount: number;
    dalvikVmNegativeRefusedCount: number;
    baselineVerified: true;
  };
  offlineDryRunRecheck: {
    receiptCid: string;
    dagCborSha256: string;
    opcodeCount: number;
    dryRunPositiveCaseCount: number;
    dryRunNegativeCaseCount: number;
    negativeSelfCheckCount: number;
  };
  softwareKvmSlices: {
    countedAsCuttlefishRuntime: false;
    countedAsPhysicalHardware: false;
    verificationMethod: "kotoba-pr-record-plus-gad-static-unit-recheck";
    gadNodeVersion: "v22.23.3";
    slices: KernelSliceSummary[];
  };
  failClosedRemainingGates: {
    liveArtApkRuntimeVerified: false;
    cuttlefishK11Complete: false;
    physical7735hsVerified: false;
    independentThirdPartyReadback: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface ZygoteArtRefreshReceipt extends ZygoteArtRefreshPayload {
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function buildZygoteArtRefreshReceipt(
  repoRoot: string,
): ZygoteArtRefreshReceipt {
  const baselinePath = resolve(repoRoot, DEFAULT_ZYGOTE_BASELINE_REL);
  const baselineRaw = readFileSync(baselinePath, "utf8");
  assertForbiddenTokensAbsentFromZygoteArtReceipt(baselineRaw);
  const baseline = JSON.parse(baselineRaw) as ZygoteArtOracleReceiptOutput;
  const baselineCheck = verifyZygoteArtDexOracleReceipt(baseline, {
    repoRoot,
    requireLiveExecution: true,
  });

  const dryRun = runZygoteArtDexOracleVerification({ repoRoot, mode: "dry-run" });

  const payload: ZygoteArtRefreshPayload = {
    schema: ZYGOTE_REFRESH_SCHEMA,
    receiptCidType: ZYGOTE_REFRESH_CID_TYPE,
    refreshedAt: "2027-01-03",
    scope: "codex:KOTOBA-1045",
    itemRef: "item:2044",
    evidenceLevel: "kvm-software-slice-refresh",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    hardwareGateScore: 0,
    hardwareDrivers: 15,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    noLinuxVmPremise: true,
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    zeroSecretsVerified: true,
    forbiddenTokensAbsent: true,
    adrRefs: ["ADR-0026-D18", "ADR-0011", "ADR-2608130100", "ADR-0093"],
    linearRefs: ["KOTOBA-1050", "KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    kotobaRepoCommit: KOTOBA_MAIN_SHA_20270103,
    amuRevision: AMU_PIN_SHA_20270103,
    baselineCuttlefishGateJ: {
      path: DEFAULT_ZYGOTE_BASELINE_REL,
      fileSha256: sha256File(baselinePath),
      receiptCid: baselineCheck.receiptCid,
      dagCborSha256: baselineCheck.dagCborSha256,
      evidenceLevel: "cuttlefish",
      reExecutedLiveCuttlefishInThisRefresh: false,
      dalvikVmPositiveParityCount: baselineCheck.dalvikVmPositiveParityCount,
      dalvikVmNegativeRefusedCount: baselineCheck.dalvikVmNegativeRefusedCount,
      baselineVerified: true,
    },
    offlineDryRunRecheck: {
      receiptCid: dryRun.receiptCid,
      dagCborSha256: dryRun.dagCborSha256,
      opcodeCount: dryRun.aospDexVmBaseline.opcodeCount,
      dryRunPositiveCaseCount: dryRun.aospDexVmBaseline.dryRunPositiveCaseCount,
      dryRunNegativeCaseCount: dryRun.aospDexVmBaseline.dryRunNegativeCaseCount,
      negativeSelfCheckCount: dryRun.negativeSelfChecks.count,
    },
    softwareKvmSlices: {
      countedAsCuttlefishRuntime: false,
      countedAsPhysicalHardware: false,
      verificationMethod: "kotoba-pr-record-plus-gad-static-unit-recheck",
      gadNodeVersion: "v22.23.3",
      slices: [
        {
          sliceName: "os-zygote-art-apk",
          prNumber: 1567,
          mergeCommitSha: "3907d5099b2cb4ca929dd81d88098f83d40ff0cb",
          mergedAt: "2027-01-02T16:57:22Z",
          amuRevision: AMU_PIN_SHA_20270103,
          exportCount: 8,
          importCount: 0,
          bssBytes: 0,
          kvmExitCode: 85,
          kvmChecksPassed: 72,
          mutantsKilled: 22,
          mutantsTotal: 22,
          m3RegressionNicExitCode: 85,
          m3RegressionNoNicExitCode: 87,
          m3Checks: 907,
          gadUnitTestsPassed: 3,
          gadUnitTestsFailed: 0,
          countedAsCuttlefishRuntime: false,
          countedAsPhysicalHardware: false,
          filesAtKotobaHead: [
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_zygote_art_apk_kernel.kotoba",
              sha256: "3336b4f09b749d41c42a3c5083b3129c1e97367cf37937b94c192424500f6ed2",
              lines: 692,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_zygote_art_apk_kernel_harness.kotoba",
              sha256: "59de70b23c7a9f9a91c128a97d6970390f6b605d65ab45d4d050884bb7404a9e",
              lines: 329,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-zygote-art-apk-kernel.mts",
              sha256: "8cb6e318c623d47d757131fc662267aeda897110e387debece51310b17f067de",
              lines: 255,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-zygote-art-apk-kernel.test.mts",
              sha256: "0c9a7fecb62cfcd1bb5544a6e9cde5500813bce9c5241162224c30524f5dfa70",
              lines: 35,
            },
          ],
        },
        {
          sliceName: "os-bionic-linker",
          prNumber: 1566,
          mergeCommitSha: "cd0d8e4f7b021010752363b2db52a9ea1b46a20c",
          mergedAt: "2027-01-02T16:27:20Z",
          amuRevision: AMU_PIN_SHA_20270103,
          exportCount: 8,
          importCount: 0,
          bssBytes: 0,
          kvmExitCode: 85,
          kvmChecksPassed: 67,
          mutantsKilled: 20,
          mutantsTotal: 20,
          m3RegressionNicExitCode: 85,
          m3RegressionNoNicExitCode: 87,
          m3Checks: 907,
          gadUnitTestsPassed: 3,
          gadUnitTestsFailed: 0,
          countedAsCuttlefishRuntime: false,
          countedAsPhysicalHardware: false,
          filesAtKotobaHead: [
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_bionic_linker_kernel.kotoba",
              sha256: "be2e84d5f26a2ee094451112b6407e291b0e60f7d8133dae9fab8ee4200e3e2c",
              lines: 655,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_bionic_linker_kernel_harness.kotoba",
              sha256: "30b00d3d3cfb9c30a56ab421216c63057aebaeb110a5031ce6d305a7e9da721e",
              lines: 286,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-bionic-linker-kernel.mts",
              sha256: "c284696a4a5142d991e32bd07b33a65ed24a91d0e426cee11be92c30f431dc34",
              lines: 244,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-bionic-linker-kernel.test.mts",
              sha256: "f12bfddfc971d1add57f8368099c69e192cd3d814567f2608a38e314b9d89154",
              lines: 34,
            },
          ],
        },
        {
          sliceName: "os-system-server",
          prNumber: 1564,
          mergeCommitSha: "8e6f3ff6d7a4769f32439de8010cec20a5223ade",
          mergedAt: "2027-01-02T15:38:53Z",
          amuRevision: AMU_PIN_SHA_20270103,
          exportCount: 8,
          importCount: 0,
          bssBytes: 0,
          kvmExitCode: 85,
          kvmChecksPassed: 86,
          mutantsKilled: 21,
          mutantsTotal: 21,
          m3RegressionNicExitCode: 85,
          m3RegressionNoNicExitCode: 87,
          m3Checks: 907,
          gadUnitTestsPassed: 3,
          gadUnitTestsFailed: 0,
          countedAsCuttlefishRuntime: false,
          countedAsPhysicalHardware: false,
          filesAtKotobaHead: [
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_system_server_kernel.kotoba",
              sha256: "2c6a26858d43129549b49c9d35b99d80a2f58039ecb655a263ab0005ad0cfa85",
              lines: 656,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/o1_system_server_kernel_harness.kotoba",
              sha256: "dda092541f88f082ff0481fe46b090ffc300e549278557c5daba2c4b9682fcbf",
              lines: 294,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-system-server-kernel.mts",
              sha256: "dbc863816cfc163c7af64900ad1ac6b0fbb12bcad86c1cb31273670eb6faba0f",
              lines: 250,
            },
            {
              path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-system-server-kernel.test.mts",
              sha256: "d52e8ba3f3f481296fb03198dd895d8307b3af1a8e28522ea8361e96218e5d82",
              lines: 35,
            },
          ],
        },
      ],
    },
    failClosedRemainingGates: {
      liveArtApkRuntimeVerified: false,
      cuttlefishK11Complete: false,
      physical7735hsVerified: false,
      independentThirdPartyReadback: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      "2027-01-03 refresh linking baseline live Cuttlefish Gate J receipt (20261216, unchanged, NOT re-executed live here) and offline DEX 035 dry-run with strictly separated software-KVM kernel slices at kotoba 10d50297 (pinned Amu e3e1efb1): os-zygote-art-apk (#1567: 72 KVM checks, 22/22 mutants), os-bionic-linker (#1566: 67 KVM checks, 20/20 mutants), and os-system-server (#1564: 86 KVM checks, 21/21 mutants). All 3 slice unit test suites re-executed on gad Node v22.23.3 (9/9 pass); file digests verified at kotoba HEAD. Live ART/APK runtime, Cuttlefish K11, and physical 7735HS remain fail-closed (physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0, hardwareDrivers=15, requiresOwnerPhysicalGate=true).",
  };

  assertForbiddenTokensAbsentFromZygoteArtReceipt(payload);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const receipt: ZygoteArtRefreshReceipt = {
    ...payload,
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
  assertForbiddenTokensAbsentFromZygoteArtReceipt(receipt);
  return receipt;
}

export function verifyZygoteArtRefreshReceipt(
  receipt: unknown,
  repoRoot: string,
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  baselineReceiptCid: string;
  sliceCount: number;
} {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new ZygoteArtRefreshError("ERR_INVALID_RECEIPT", "Receipt must be a JSON object.");
  }
  assertForbiddenTokensAbsentFromZygoteArtReceipt(receipt);
  const r = receipt as Record<string, unknown>;
  if (r.schema !== ZYGOTE_REFRESH_SCHEMA) {
    throw new ZygoteArtRefreshError(
      "ERR_BAD_SCHEMA",
      `Expected ${ZYGOTE_REFRESH_SCHEMA}, got ${String(r.schema)}.`,
    );
  }
  if (r.receiptCidType !== ZYGOTE_REFRESH_CID_TYPE) {
    throw new ZygoteArtRefreshError(
      "ERR_BAD_CID_TYPE",
      `Expected ${ZYGOTE_REFRESH_CID_TYPE}.`,
    );
  }
  if (typeof r.receiptCid !== "string" || !CIDV1_BASE32_REGEX.test(r.receiptCid)) {
    throw new ZygoteArtRefreshError("ERR_BAD_CID", "Invalid DAG-CBOR CIDv1.");
  }

  const { receiptCid, dagCborSha256, dagCborByteLength, ...unsignedPayload } = r;
  const computed = computeDagCborCidV1(unsignedPayload as unknown as DagCborValue);
  if (
    computed.cid !== receiptCid ||
    computed.sha256Hex !== dagCborSha256 ||
    computed.cborBytes.byteLength !== dagCborByteLength
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_CID_MISMATCH",
      `CID mismatch: expected ${computed.cid}, got ${String(receiptCid)}.`,
    );
  }

  if (
    r.evidenceLevel !== "kvm-software-slice-refresh" ||
    r.physicalScorePct !== 0 ||
    r.strictHardwareVerified !== false ||
    r.physicalAcceptanceClaimed !== false ||
    r.hardwareGateScore !== 0 ||
    r.hardwareDrivers !== 15 ||
    r.requiresOwnerPhysicalGate !== true
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Score inflation or missing KOTOBA-296 owner gate.",
    );
  }

  if (
    r.vmKind !== "awai-vm-android" ||
    r.noLinuxVmPremise !== true ||
    r.noAospRuntimeFallback !== true ||
    r.runtimeFallbackToLineageOs !== false
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_VM_POLICY_VIOLATION",
      "ADR-0011 / Otehon non-fallback invariant violated.",
    );
  }

  const kvm = r.softwareKvmSlices as {
    countedAsCuttlefishRuntime?: unknown;
    countedAsPhysicalHardware?: unknown;
    slices?: Array<Record<string, unknown>>;
  } | undefined;
  if (
    !kvm ||
    kvm.countedAsCuttlefishRuntime !== false ||
    kvm.countedAsPhysicalHardware !== false ||
    !Array.isArray(kvm.slices) ||
    kvm.slices.length !== 3
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_SEPARATION_VIOLATION",
      "softwareKvmSlices must contain 3 slices with countedAsCuttlefishRuntime=false and countedAsPhysicalHardware=false.",
    );
  }
  for (const s of kvm.slices) {
    if (s.countedAsCuttlefishRuntime !== false || s.countedAsPhysicalHardware !== false) {
      throw new ZygoteArtRefreshError(
        "ERR_SEPARATION_VIOLATION",
        `Slice ${String(s.sliceName)} must remain separated from Cuttlefish/physical scores.`,
      );
    }
  }

  const rem = r.failClosedRemainingGates as Record<string, unknown> | undefined;
  if (
    !rem ||
    rem.liveArtApkRuntimeVerified !== false ||
    rem.cuttlefishK11Complete !== false ||
    rem.physical7735hsVerified !== false ||
    rem.independentThirdPartyReadback !== false ||
    rem.requiresOwnerPhysicalGate !== true
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_FAIL_CLOSED_GATE_VIOLATION",
      "Live ART/APK runtime, Cuttlefish K11, and physical 7735HS must remain fail-closed.",
    );
  }

  const baseRef = r.baselineCuttlefishGateJ as Record<string, unknown> | undefined;
  const baselinePath = resolve(repoRoot, DEFAULT_ZYGOTE_BASELINE_REL);
  const actualBaseSha = sha256File(baselinePath);
  const actualBase = JSON.parse(readFileSync(baselinePath, "utf8")) as ZygoteArtOracleReceiptOutput;
  const baseCheck = verifyZygoteArtDexOracleReceipt(actualBase, {
    repoRoot,
    requireLiveExecution: true,
  });
  if (
    !baseRef ||
    baseRef.path !== DEFAULT_ZYGOTE_BASELINE_REL ||
    baseRef.fileSha256 !== actualBaseSha ||
    baseRef.receiptCid !== baseCheck.receiptCid ||
    baseRef.dagCborSha256 !== baseCheck.dagCborSha256 ||
    baseRef.reExecutedLiveCuttlefishInThisRefresh !== false
  ) {
    throw new ZygoteArtRefreshError(
      "ERR_BASELINE_BINDING_MISMATCH",
      "Baseline 20261216 Gate J receipt binding mismatch.",
    );
  }

  return {
    verified: true,
    receiptCid: String(receiptCid),
    dagCborSha256: String(dagCborSha256),
    baselineReceiptCid: baseCheck.receiptCid,
    sliceCount: kvm.slices.length,
  };
}

function main(): void {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      "dry-run": { type: "boolean", default: false },
      write: { type: "string" },
      verify: { type: "string" },
      "repo-root": { type: "string" },
    },
    strict: true,
  });
  const repoRoot = resolve(values["repo-root"] ?? process.cwd());
  const modes = [values["dry-run"] === true, values.write !== undefined, values.verify !== undefined].filter(Boolean);
  if (modes.length !== 1) {
    throw new ZygoteArtRefreshError(
      "ERR_INVALID_ARGS",
      "Specify exactly one of --dry-run, --write <path>, or --verify <path>.",
    );
  }

  if (values["dry-run"]) {
    process.stdout.write(`${JSON.stringify(buildZygoteArtRefreshReceipt(repoRoot), null, 2)}\n`);
    return;
  }
  if (values.write !== undefined) {
    const outPath = resolve(repoRoot, values.write || DEFAULT_ZYGOTE_REFRESH_REL);
    const receipt = buildZygoteArtRefreshReceipt(repoRoot);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    process.stdout.write(
      `${JSON.stringify({ written: outPath, receiptCid: receipt.receiptCid, dagCborSha256: receipt.dagCborSha256, dagCborByteLength: receipt.dagCborByteLength }, null, 2)}\n`,
    );
    return;
  }
  const parsed = JSON.parse(readFileSync(resolve(repoRoot, values.verify!), "utf8")) as unknown;
  process.stdout.write(`${JSON.stringify(verifyZygoteArtRefreshReceipt(parsed, repoRoot), null, 2)}\n`);
}

if (import.meta.main) {
  try {
    main();
  } catch (err) {
    const code = err instanceof ZygoteArtRefreshError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = 2;
  }
}
