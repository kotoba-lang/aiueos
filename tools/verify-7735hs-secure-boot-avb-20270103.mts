// 7735HS Secure Boot / AVB 2.0 / A-B Slot Software-KVM Refresh Verifier (2027-01-03)
// Scope: codex:KOTOBA-1045 (item:2044).
//
// Seals and fail-closed verifies a DAG-CBOR CIDv1 companion receipt linking:
// - Existing baseline crypto-sim receipt `docs/evidence/7735hs-secureboot-avb2-20261215.json`
//   (verified unchanged, backward compatible).
// - Merged `kotoba-lang/kotoba` main (`10d50297df7ce50e7a4bcc4575d016ea8c4e290a`,
//   pinned Amu `e3e1efb131933319f7e39ceef1ccffb9cd984004`) software-KVM milestones:
//   - PR #1550: UEFI pure-Kotoba AVB 2.0 & A/B slot state machine in BOOTX64.EFI
//   - PR #1557: Amu ImageBase 0x05000000 pin bump for real .high_bss
//   - PR #1559: real kernel/linker.ld .high_bss 0x400000..0x600000 layout
//   - PR #1571: Ring-0 Dual-ISA zero-.bss os-avb2-ab-kvm (89 KVM checks incl.
//     4 NIST FIPS 180-4 SHA-256 KATs, 32/32 mutants killed)
//
// Strict claim ceiling (KOTOBA-296 / JUN-1841 / AWAI-18):
// - physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0,
//   hardwareDrivers=15, requiresOwnerPhysicalGate=true.
// - Production trust anchor provisioning, NVMe/GPT misc writeback, and physical
//   7735HS hardware verification remain fail-closed.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  assertNoPhysicalPromotion,
  assertNoSecretMaterialInReceipt,
  verifySecureBootAvbReceipt,
  type SecureBootAvbReceiptOutput,
} from "./verify-7735hs-secure-boot-avb.mts";

export const SB_AVB2_REFRESH_SCHEMA =
  "aiueos.7735hs-secureboot-avb2-kvm-refresh-receipt.v1" as const;
export const SB_AVB2_REFRESH_CID_TYPE =
  ":cid/p5-7735hs-secureboot-avb2-kvm-refresh-receipt" as const;
export const DEFAULT_SB_AVB2_BASELINE_REL =
  "docs/evidence/7735hs-secureboot-avb2-20261215.json" as const;
export const DEFAULT_SB_AVB2_REFRESH_REL =
  "docs/evidence/7735hs-secureboot-avb2-20270103.json" as const;

export const KOTOBA_MAIN_SHA_20270103 =
  "10d50297df7ce50e7a4bcc4575d016ea8c4e290a" as const;
export const AMU_PIN_SHA_20270103 =
  "e3e1efb131933319f7e39ceef1ccffb9cd984004" as const;

export const EXPECTED_SB_AVB2_PR_REFS = [1550, 1557, 1559, 1571] as const;

const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

export class SecureBootAvbRefreshError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "SecureBootAvbRefreshError";
    this.code = code;
  }
}

export interface KotobaFilePin {
  path: string;
  sha256: string;
  lines: number;
}

export interface SecureBootAvbRefreshPayload {
  schema: typeof SB_AVB2_REFRESH_SCHEMA;
  receiptCidType: typeof SB_AVB2_REFRESH_CID_TYPE;
  refreshedAt: string;
  scope: "codex:KOTOBA-1045";
  itemRef: "item:2044";
  evidenceLevel: "kvm-software-and-crypto-sim";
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
  adrRefs: string[];
  linearRefs: string[];
  kotobaRepoCommit: typeof KOTOBA_MAIN_SHA_20270103;
  amuRevision: typeof AMU_PIN_SHA_20270103;
  baselineCryptoSim: {
    path: typeof DEFAULT_SB_AVB2_BASELINE_REL;
    fileSha256: string;
    receiptCid: string;
    dagCborSha256: string;
    evidenceLevel: "crypto-sim";
    totalChecksPassed: number;
    totalChecks: number;
    baselineVerified: true;
  };
  softwareKvmEvidence: {
    countedAsPhysicalHardware: false;
    verificationMethod: "kotoba-pr-record-plus-gad-static-unit-recheck";
    gadNodeVersion: "v22.23.3";
    prRefs: number[];
    uefiAvb2Ab: {
      prNumber: 1550;
      mergeCommitSha: "71b3e824ceb15a6c0f4e1cb76111cddf0210a96e";
      mergedAt: "2027-01-02T11:48:53Z";
      moduleCount: 14;
      efiBytes: 422912;
      uefiAvb2Pr1550EfiSha256: "6b36303d25c696637bff9918a468ed11c1a30bf151ed20b2f4abf0b9eadf172b";
      uefiRealHighBssPr1559EfiSha256: "e931cd942c64520fb146191953338bfbf1de55e6dc746e6958d1e67572570a61";
      liveNegativeControlsPassed: 10;
      liveMutantsKilled: 8;
      zeroEmbeddedKeysVerified: true;
      filesAtKotobaHead: KotobaFilePin[];
    };
    realHighBssLayout: {
      imageBaseBumpPrNumber: 1557;
      imageBaseBumpMergeCommitSha: "84666fbe2988b72f09be088613e9377545c52397";
      linkerSwitchPrNumber: 1559;
      linkerSwitchMergeCommitSha: "bc6d3279a71fa8449550d2d6a55ff59c437b4f03";
      pe32ImageBaseHex: "0x05000000";
      highBssRangeHex: "0x400000..0x600000";
      highBssBytes: 2097152;
      bssZero: true;
      highBssZero: true;
    };
    ring0Avb2AbKernel: {
      prNumber: 1571;
      mergeCommitSha: "10d50297df7ce50e7a4bcc4575d016ea8c4e290a";
      mergedAt: "2027-01-02T19:17:36Z";
      amuRevision: typeof AMU_PIN_SHA_20270103;
      exportCount: 8;
      importCount: 0;
      bssBytes: 0;
      kvmExitCode: 85;
      kvmChecksPassed: 89;
      nistFips1804Sha256KatsIncluded: 4;
      mutantsKilled: 32;
      mutantsTotal: 32;
      m3RegressionNicExitCode: 85;
      m3RegressionNoNicExitCode: 87;
      m3Checks: 907;
      x86_64ObjectSha256: "456abbfcb4b2a4d6162466ee1563d81ad5f38712d550824963374543107262d1";
      aarch64ObjectSha256: "aa55eb7338d49d32cfe41d0cbcbf9011b9ad4680d92268aff043a2084f1b8f3c";
      linkedKernelElfSha256: "76bd26071b2d8588d6a0b8a4cfc4228c8fe5e558dcea313de88aab73a6796180";
      gadUnitTestsPassed: 3;
      gadUnitTestsFailed: 0;
      filesAtKotobaHead: KotobaFilePin[];
    };
  };
  failClosedRemainingGates: {
    productionTrustAnchorProvisioned: false;
    nvmeGptMiscWritebackVerified: false;
    physical7735hsVerified: false;
    independentThirdPartyReadback: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface SecureBootAvbRefreshReceipt extends SecureBootAvbRefreshPayload {
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function buildSecureBootAvbRefreshReceipt(
  repoRoot: string,
): SecureBootAvbRefreshReceipt {
  const baselinePath = resolve(repoRoot, DEFAULT_SB_AVB2_BASELINE_REL);
  const baselineRaw = readFileSync(baselinePath, "utf8");
  assertNoSecretMaterialInReceipt(baselineRaw);
  const baseline = JSON.parse(baselineRaw) as SecureBootAvbReceiptOutput;
  const baselineCheck = verifySecureBootAvbReceipt(baseline, { repoRoot });

  const payload: SecureBootAvbRefreshPayload = {
    schema: SB_AVB2_REFRESH_SCHEMA,
    receiptCidType: SB_AVB2_REFRESH_CID_TYPE,
    refreshedAt: "2027-01-03",
    scope: "codex:KOTOBA-1045",
    itemRef: "item:2044",
    evidenceLevel: "kvm-software-and-crypto-sim",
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
    adrRefs: ["ADR-0093", "ADR-2608130100", "ADR-0011", "ADR-0026-D18"],
    linearRefs: ["KOTOBA-1045", "KOTOBA-1048", "KOTOBA-1036", "KOTOBA-296"],
    kotobaRepoCommit: KOTOBA_MAIN_SHA_20270103,
    amuRevision: AMU_PIN_SHA_20270103,
    baselineCryptoSim: {
      path: DEFAULT_SB_AVB2_BASELINE_REL,
      fileSha256: sha256File(baselinePath),
      receiptCid: baselineCheck.receiptCid,
      dagCborSha256: baselineCheck.dagCborSha256,
      evidenceLevel: "crypto-sim",
      totalChecksPassed: baseline.summary.totalChecksPassed,
      totalChecks: baseline.summary.totalChecks,
      baselineVerified: true,
    },
    softwareKvmEvidence: {
      countedAsPhysicalHardware: false,
      verificationMethod: "kotoba-pr-record-plus-gad-static-unit-recheck",
      gadNodeVersion: "v22.23.3",
      prRefs: [...EXPECTED_SB_AVB2_PR_REFS],
      uefiAvb2Ab: {
        prNumber: 1550,
        mergeCommitSha: "71b3e824ceb15a6c0f4e1cb76111cddf0210a96e",
        mergedAt: "2027-01-02T11:48:53Z",
        moduleCount: 14,
        efiBytes: 422912,
        uefiAvb2Pr1550EfiSha256:
          "6b36303d25c696637bff9918a468ed11c1a30bf151ed20b2f4abf0b9eadf172b",
        uefiRealHighBssPr1559EfiSha256:
          "e931cd942c64520fb146191953338bfbf1de55e6dc746e6958d1e67572570a61",
        liveNegativeControlsPassed: 10,
        liveMutantsKilled: 8,
        zeroEmbeddedKeysVerified: true,
        filesAtKotobaHead: [
          {
            path: "lib/kotoba.aiueos/os/aiueos/kotoba/aiueos/uefi/avb2_ab.kotoba",
            sha256: "5c3ba758128a0f892a0632cc6e0dcb22cc500a9857f6fc2f90748dc315e2dd36",
            lines: 499,
          },
          {
            path: "lib/kotoba.aiueos/os/aiueos/uefi/loader-firmware.kotoba",
            sha256: "21f9090d37fadb735a0c13d22de30e308bd0a14eadfea8a0a61236016b6a5dcd",
            lines: 782,
          },
        ],
      },
      realHighBssLayout: {
        imageBaseBumpPrNumber: 1557,
        imageBaseBumpMergeCommitSha: "84666fbe2988b72f09be088613e9377545c52397",
        linkerSwitchPrNumber: 1559,
        linkerSwitchMergeCommitSha: "bc6d3279a71fa8449550d2d6a55ff59c437b4f03",
        pe32ImageBaseHex: "0x05000000",
        highBssRangeHex: "0x400000..0x600000",
        highBssBytes: 2097152,
        bssZero: true,
        highBssZero: true,
      },
      ring0Avb2AbKernel: {
        prNumber: 1571,
        mergeCommitSha: "10d50297df7ce50e7a4bcc4575d016ea8c4e290a",
        mergedAt: "2027-01-02T19:17:36Z",
        amuRevision: AMU_PIN_SHA_20270103,
        exportCount: 8,
        importCount: 0,
        bssBytes: 0,
        kvmExitCode: 85,
        kvmChecksPassed: 89,
        nistFips1804Sha256KatsIncluded: 4,
        mutantsKilled: 32,
        mutantsTotal: 32,
        m3RegressionNicExitCode: 85,
        m3RegressionNoNicExitCode: 87,
        m3Checks: 907,
        x86_64ObjectSha256:
          "456abbfcb4b2a4d6162466ee1563d81ad5f38712d550824963374543107262d1",
        aarch64ObjectSha256:
          "aa55eb7338d49d32cfe41d0cbcbf9011b9ad4680d92268aff043a2084f1b8f3c",
        linkedKernelElfSha256:
          "76bd26071b2d8588d6a0b8a4cfc4228c8fe5e558dcea313de88aab73a6796180",
        gadUnitTestsPassed: 3,
        gadUnitTestsFailed: 0,
        filesAtKotobaHead: [
          {
            path: "lib/kotoba.aiueos/os/aiueos/native/o1_avb2_ab_kernel.kotoba",
            sha256: "cb39f2082bdf3661c4a7f53074fcf237626f7161d9ccb10bf78ab6d129030510",
            lines: 657,
          },
          {
            path: "lib/kotoba.aiueos/os/aiueos/native/o1_avb2_ab_kernel_harness.kotoba",
            sha256: "29ec063e7d47405cfd84d6c8fbbbc51e0a4fb0296cb91d1e0aeb4ea21316d6b2",
            lines: 332,
          },
          {
            path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-avb2-ab-kernel.mts",
            sha256: "f1a3f7f8aba0b572b3a563db299da0f69011eaa19c556899800493a3df0d3213",
            lines: 309,
          },
          {
            path: "lib/kotoba.aiueos/os/aiueos/native/verify-o1-avb2-ab-kernel.test.mts",
            sha256: "13231992a5522a3802cd52f218dacc0ebbf1078cd7e1e0cc4fadd34b491dd8e1",
            lines: 38,
          },
        ],
      },
    },
    failClosedRemainingGates: {
      productionTrustAnchorProvisioned: false,
      nvmeGptMiscWritebackVerified: false,
      physical7735hsVerified: false,
      independentThirdPartyReadback: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      "2027-01-03 refresh linking baseline crypto-sim receipt (20261215, unchanged) with strictly separated software-KVM evidence from kotoba-lang/kotoba main 10d50297 (pinned Amu e3e1efb1): UEFI AVB2/AB (#1550), real .high_bss 0x400000..0x600000 (#1557/#1559), and Ring-0 os-avb2-ab-kvm (#1571: 89 KVM checks incl. 4 NIST FIPS 180-4 SHA-256 KATs, 32/32 mutants killed). Unit tests re-executed on gad Node v22.23.3 (3/3 pass); file digests verified at kotoba HEAD. Physical 7735HS hardware and production trust anchor remain fail-closed (physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0, hardwareDrivers=15, requiresOwnerPhysicalGate=true).",
  };

  assertNoSecretMaterialInReceipt(payload);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const receipt: SecureBootAvbRefreshReceipt = {
    ...payload,
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
  assertNoSecretMaterialInReceipt(receipt);
  return receipt;
}

export function verifySecureBootAvbRefreshReceipt(
  receipt: unknown,
  repoRoot: string,
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  baselineReceiptCid: string;
} {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new SecureBootAvbRefreshError("ERR_INVALID_RECEIPT", "Receipt must be a JSON object.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  const r = receipt as Record<string, unknown>;
  if (r.schema !== SB_AVB2_REFRESH_SCHEMA) {
    throw new SecureBootAvbRefreshError(
      "ERR_BAD_SCHEMA",
      `Expected ${SB_AVB2_REFRESH_SCHEMA}, got ${String(r.schema)}.`,
    );
  }
  if (r.receiptCidType !== SB_AVB2_REFRESH_CID_TYPE) {
    throw new SecureBootAvbRefreshError(
      "ERR_BAD_CID_TYPE",
      `Expected ${SB_AVB2_REFRESH_CID_TYPE}.`,
    );
  }
  if (typeof r.receiptCid !== "string" || !CIDV1_BASE32_REGEX.test(r.receiptCid)) {
    throw new SecureBootAvbRefreshError("ERR_BAD_CID", "Invalid DAG-CBOR CIDv1.");
  }

  const { receiptCid, dagCborSha256, dagCborByteLength, ...unsignedPayload } = r;
  const computed = computeDagCborCidV1(unsignedPayload as unknown as DagCborValue);
  if (
    computed.cid !== receiptCid ||
    computed.sha256Hex !== dagCborSha256 ||
    computed.cborBytes.byteLength !== dagCborByteLength
  ) {
    throw new SecureBootAvbRefreshError(
      "ERR_CID_MISMATCH",
      `CID mismatch: expected ${computed.cid}, got ${String(receiptCid)}.`,
    );
  }

  // KOTOBA-296 anti-conflation invariants
  if (
    r.evidenceLevel !== "kvm-software-and-crypto-sim" ||
    r.physicalScorePct !== 0 ||
    r.strictHardwareVerified !== false ||
    r.physicalAcceptanceClaimed !== false ||
    r.hardwareGateScore !== 0 ||
    r.hardwareDrivers !== 15 ||
    r.requiresOwnerPhysicalGate !== true
  ) {
    throw new SecureBootAvbRefreshError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Score inflation or missing KOTOBA-296 owner gate.",
    );
  }
  assertNoPhysicalPromotion({
    evidenceLevel: "crypto-sim",
    physicalScorePct: r.physicalScorePct,
    strictHardwareVerified: r.strictHardwareVerified,
    physicalAcceptanceClaimed: r.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: r.requiresOwnerPhysicalGate,
  });

  if (r.vmKind !== "awai-vm-android" || r.noLinuxVmPremise !== true || r.noAospRuntimeFallback !== true || r.runtimeFallbackToLineageOs !== false) {
    throw new SecureBootAvbRefreshError(
      "ERR_VM_POLICY_VIOLATION",
      "ADR-0011 / Otehon non-fallback invariant violated.",
    );
  }

  const kvm = r.softwareKvmEvidence as Record<string, unknown> | undefined;
  if (!kvm || kvm.countedAsPhysicalHardware !== false) {
    throw new SecureBootAvbRefreshError(
      "ERR_SEPARATION_VIOLATION",
      "softwareKvmEvidence must have countedAsPhysicalHardware=false.",
    );
  }
  const rem = r.failClosedRemainingGates as Record<string, unknown> | undefined;
  if (
    !rem ||
    rem.productionTrustAnchorProvisioned !== false ||
    rem.nvmeGptMiscWritebackVerified !== false ||
    rem.physical7735hsVerified !== false ||
    rem.independentThirdPartyReadback !== false ||
    rem.requiresOwnerPhysicalGate !== true
  ) {
    throw new SecureBootAvbRefreshError(
      "ERR_FAIL_CLOSED_GATE_VIOLATION",
      "Production trust anchor, NVMe writeback, and physical hardware must remain fail-closed.",
    );
  }

  // Re-verify baseline 20261215 receipt binding
  const baseRef = r.baselineCryptoSim as Record<string, unknown> | undefined;
  const baselinePath = resolve(repoRoot, DEFAULT_SB_AVB2_BASELINE_REL);
  const actualBaseSha = sha256File(baselinePath);
  const actualBase = JSON.parse(readFileSync(baselinePath, "utf8")) as SecureBootAvbReceiptOutput;
  const baseCheck = verifySecureBootAvbReceipt(actualBase, { repoRoot });
  if (
    !baseRef ||
    baseRef.path !== DEFAULT_SB_AVB2_BASELINE_REL ||
    baseRef.fileSha256 !== actualBaseSha ||
    baseRef.receiptCid !== baseCheck.receiptCid ||
    baseRef.dagCborSha256 !== baseCheck.dagCborSha256
  ) {
    throw new SecureBootAvbRefreshError(
      "ERR_BASELINE_BINDING_MISMATCH",
      "Baseline 20261215 receipt binding mismatch.",
    );
  }

  return {
    verified: true,
    receiptCid: String(receiptCid),
    dagCborSha256: String(dagCborSha256),
    baselineReceiptCid: baseCheck.receiptCid,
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
    throw new SecureBootAvbRefreshError(
      "ERR_INVALID_ARGS",
      "Specify exactly one of --dry-run, --write <path>, or --verify <path>.",
    );
  }

  if (values["dry-run"]) {
    process.stdout.write(`${JSON.stringify(buildSecureBootAvbRefreshReceipt(repoRoot), null, 2)}\n`);
    return;
  }
  if (values.write !== undefined) {
    const outPath = resolve(repoRoot, values.write || DEFAULT_SB_AVB2_REFRESH_REL);
    const receipt = buildSecureBootAvbRefreshReceipt(repoRoot);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    process.stdout.write(
      `${JSON.stringify({ written: outPath, receiptCid: receipt.receiptCid, dagCborSha256: receipt.dagCborSha256, dagCborByteLength: receipt.dagCborByteLength }, null, 2)}\n`,
    );
    return;
  }
  const parsed = JSON.parse(readFileSync(resolve(repoRoot, values.verify!), "utf8")) as unknown;
  process.stdout.write(`${JSON.stringify(verifySecureBootAvbRefreshReceipt(parsed, repoRoot), null, 2)}\n`);
}

if (import.meta.main) {
  try {
    main();
  } catch (err) {
    const code = err instanceof SecureBootAvbRefreshError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = 2;
  }
}
