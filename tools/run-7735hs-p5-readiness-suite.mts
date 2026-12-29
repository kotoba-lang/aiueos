import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import {
  computeDagCborCidV1,
  runOracleHarness,
  type DagCborValue,
  type HarnessOutput,
  type VectorFamilyResult,
} from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  CANONICAL_LINEAGE24_VERIFICATION_SURFACES,
  EXPECTED_CUTTLEFISH_LAYER_COUNT,
  EXPECTED_DISK_BYTES,
  EXPECTED_GPT_PARTITION_COUNT,
  EXPECTED_LINEAGE24_SURFACE_COUNT,
  EXPECTED_LOGICAL_SECTOR_BYTES,
  EXPECTED_NIC_DRIVERS,
  EXPECTED_PHYSICAL_SECTOR_BYTES,
  EXPECTED_SCORECARD_ROW_COUNT,
  EXPECTED_SCORECARD_WEIGHT_SUM,
  EXPECTED_SECURE_BOOT_KEYS,
  EXPECTED_YELLOW_CARP_BLOBS,
  verify7735hsP5Manifest,
  type Lineage24DifferentialSurface,
  type P5RamLiveManifestOutput,
} from "./build-7735hs-p5-manifest.mts";
import {
  assertLogicalSector512e,
  assertNoLinuxVmPremise,
  assertNoOtehonFallback,
  detectHostQemuTooling,
  loadAndValidateDistributionProfile,
  runP5AcceptHarness,
  type HostQemuTooling,
  type LoadedProfileBundle,
  type P5AcceptanceOutput,
} from "./p5-7735hs-accept.mts";
import {
  run7735hsLiveQemu,
  type LiveQemuReceiptOutput,
} from "./run-7735hs-live-qemu.mts";
import {
  assertNoSecretMaterialInReceipt,
  run7735hsSecureBootAvbVerification,
  verifySecureBootAvbReceipt,
  type EphemeralVerificationKeyring,
  type SecureBootAvbReceiptOutput,
} from "./verify-7735hs-secure-boot-avb.mts";
import {
  CLOSED_LINEAGE24_GAP_SURFACE_IDS,
  PHYSICAL_ONLY_SURFACE_IDS,
  runLineageos24GapSurfaceVerification,
  verifyLineageos24GapClosureReceipt,
  type Lineageos24GapClosureReceiptOutput,
} from "./verify-lineageos24-gap-surfaces.mts";
import {
  UI_SHELL_HEADLESS_SURFACE_IDS,
  runLineageos24UiShellContractsVerification,
  verifyLineageos24UiShellContractsReceipt,
  type UiShellContractsReceiptOutput,
} from "./verify-lineageos24-ui-shell-contracts.mts";
import {
  CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS,
  runCuttlefishInteractiveGuiVerification,
  verifyCuttlefishInteractiveGuiReceipt,
  type CuttlefishGuiReceiptOutput,
} from "./verify-cuttlefish-interactive-gui.mts";
import {
  runLiveOvmfSecureBootVerification,
  verifyLiveOvmfSecureBootReceipt,
  type LiveOvmfSecureBootReceiptOutput,
} from "./verify-live-ovmf-secureboot.mts";
import {
  ZYGOTE_ART_ORACLE_SURFACE_IDS,
  runZygoteArtDexOracleVerification,
  verifyZygoteArtDexOracleReceipt,
  type ZygoteArtOracleReceiptOutput,
} from "./verify-zygote-art-dex-oracle.mts";
import {
  CTS_VTS_ORACLE_SURFACE_IDS,
  runCtsVtsDifferentialOracleVerification,
  verifyCtsVtsDifferentialOracleReceipt,
  type CtsVtsOracleReceiptOutput,
} from "./verify-cts-vts-differential-oracle.mts";
import {
  DEFAULT_WIDENED_EVIDENCE_REL,
  verifyCtsVtsWidenedReceipt,
  WIDENED_DOMAIN_DEFINITIONS,
  type CtsVtsWidenedReceipt,
} from "./verify-cts-vts-widened-domains.mts";
import {
  DEFAULT_K4_RERUN_EVIDENCE_REL,
  verifyK4GreenCrossRerunReceipt,
  type K4RerunReceipt,
} from "./verify-cts-vts-k4-green-cross-rerun.mts";
import {
  DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL,
  verifyAiueosSubjectReceipt,
  type AiueosSubjectReceipt,
} from "./verify-cts-vts-aiueos-subject.mts";
import {
  DEFAULT_K10_CDD_EVIDENCE_REL,
  verifyK10CddReceipt,
  type K10CddReceipt,
} from "./verify-cts-vts-k10-cdd-platform.mts";
import {
  DEFAULT_K11_FRAMEWORK_MEIJI_EVIDENCE_REL,
  verifyK11FrameworkMeijiReceipt,
  type K11FrameworkMeijiReceipt,
} from "./verify-cts-vts-k11-framework-meiji.mts";

// ---------------------------------------------------------------------------
// Constants & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const READINESS_RECEIPT_SCHEMA = "aiueos.7735hs-p5-readiness-receipt.v1" as const;
export const READINESS_RECEIPT_CID_TYPE = ":cid/p5-7735hs-readiness-suite-receipt" as const;
export const PHYSICAL_HANDOFF_SCHEMA = "aiueos.7735hs-p5-physical-handoff.v1" as const;
export const DEFAULT_LIVE_QEMU_EVIDENCE_REL = "docs/evidence/7735hs-live-qemu-20261215.json";
export const DEFAULT_SECURE_BOOT_EVIDENCE_REL = "docs/evidence/7735hs-secureboot-avb2-20261215.json";
export const DEFAULT_GAP_CLOSURE_EVIDENCE_REL = "docs/evidence/7735hs-lineageos24-gap-closure-20261215.json";
export const DEFAULT_UI_SHELL_CONTRACTS_EVIDENCE_REL =
  "docs/evidence/7735hs-ui-shell-contracts-20261215.json";
export const DEFAULT_CUTTLEFISH_GUI_EVIDENCE_REL =
  "docs/evidence/7735hs-cuttlefish-gui-live-20261215.json";
export const DEFAULT_LIVE_OVMF_SECBOOT_EVIDENCE_REL =
  "docs/evidence/7735hs-live-ovmf-secureboot-20261215.json";
export const DEFAULT_ZYGOTE_ART_ORACLE_EVIDENCE_REL =
  "docs/evidence/7735hs-zygote-art-oracle-20261216.json";
export const DEFAULT_CTS_VTS_ORACLE_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-oracle-20261216.json";
export const DEFAULT_CTS_VTS_WIDENED_EVIDENCE_REL = DEFAULT_WIDENED_EVIDENCE_REL;
export const DEFAULT_CTS_VTS_K4_RERUN_EVIDENCE_REL = DEFAULT_K4_RERUN_EVIDENCE_REL;
export const DEFAULT_CTS_VTS_AIUEOS_SUBJECT_EVIDENCE_REL = DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL;
export const DEFAULT_CTS_VTS_K10_CDD_EVIDENCE_REL = DEFAULT_K10_CDD_EVIDENCE_REL;
export const DEFAULT_CTS_VTS_K11_FRAMEWORK_MEIJI_EVIDENCE_REL =
  DEFAULT_K11_FRAMEWORK_MEIJI_EVIDENCE_REL;
export const EXPECTED_CHILD_RECEIPT_COUNT = 25;
// Lineage24 surfaces that a passing Gate K widened domain (K5-K9) may back.
export const CTS_VTS_WIDENED_SURFACE_IDS: readonly string[] = WIDENED_DOMAIN_DEFINITIONS.flatMap(
  (d) => d.lineage24SurfaceIds,
);
export const EXPECTED_GOLDEN_VECTOR_FAMILY_COUNT = 6;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];
const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

export class P5ReadinessSuiteError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "P5ReadinessSuiteError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Types: Conformance Matrix, Child Receipts, Handoff Schema, Composite Output
// ---------------------------------------------------------------------------

export type Lineage24ConformanceCategory =
  | "implementedInOracleOrQemu"
  | "remainingPreHardwareEngineeringGap"
  | "requiresPhysical7735hsOrThirdPartyReadback";

export interface SurfaceClassificationRule {
  category: Lineage24ConformanceCategory;
  evidenceGates: string[];
  rationale: string;
}

export interface Lineage24ConformanceEntry {
  id: string;
  layer: string;
  parentSurfaceId: string;
  title: string;
  otehonOracleRef: string;
  category: Lineage24ConformanceCategory;
  oracleVectorFamily: string | null;
  oracleVectorFamilyPassed: boolean | null;
  evidenceGates: string[];
  mappedScorecardRows: string[];
  rationale: string;
  headlessProtocolContractVerified: boolean;
  interactiveCuttlefishGuiVerified: boolean;
  gapVerifierChecksPassed: boolean;
  countsTowardPhysicalP5Score: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface Lineage24LayerConformanceSummary {
  layer: string;
  parentSurfaceId: string;
  totalSurfaces: number;
  implementedInOracleOrQemu: number;
  remainingPreHardwareEngineeringGap: number;
  requiresPhysical7735hsOrThirdPartyReadback: number;
  physicalScorePct: 0;
}

export interface Lineage24ConformanceMatrix {
  schema: "aiueos.lineage24-36surface-conformance-matrix.v1";
  otehonRepository: string;
  lineageosVersion: string;
  androidVersion: string;
  manifestCommit: string;
  totalSurfaceCount: number;
  counts: {
    implementedInOracleOrQemu: number;
    remainingPreHardwareEngineeringGap: number;
    requiresPhysical7735hsOrThirdPartyReadback: number;
  };
  headlessProtocolContractVerifiedCount: number;
  interactiveCuttlefishGuiVerifiedCount: number;
  byCategory: {
    implementedInOracleOrQemu: string[];
    remainingPreHardwareEngineeringGap: string[];
    requiresPhysical7735hsOrThirdPartyReadback: string[];
  };
  byLayer: Lineage24LayerConformanceSummary[];
  zeroScoreInflationConfirmed: true;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
  surfaces: Lineage24ConformanceEntry[];
}

export interface ChildReceiptRecord {
  gate: "A" | "B" | "C" | "D" | "E" | "F" | "G" | "H" | "I" | "J" | "K";
  role: string;
  toolOrArtifact: string;
  receiptCid: string;
  receiptCidType: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  evidenceLevel: string;
  cidVerified: true;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface OwnerPhysicalHandoffSchema {
  schema: typeof PHYSICAL_HANDOFF_SCHEMA;
  linearRefs: string[];
  handanTocScope: "codex:KOTOBA-1045";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  thirdPartyReadbackRequired: true;
  verifierMustDifferFromExecutor: true;
  antiConflationRules: {
    ruleId: "KOTOBA-296";
    qemuNeverCountsAsPhysical: true;
    cuttlefishNeverCountsAsPhysical: true;
    cryptoSimNeverCountsAsPhysical: true;
    protocolVerifierNeverCountsAsPhysical: true;
    headlessProtocolContractNeverCountsAsPhysical: true;
    headlessProtocolContractNeverCountsAsInteractiveGui: true;
    liveOvmfSecbootNeverCountsAsPhysical: true;
    liveZygoteArtOracleNeverCountsAsPhysical: true;
    liveCtsVtsOracleNeverCountsAsPhysical: true;
    unverifiedEqualsUnachieved: true;
    reject4KnLogicalSectors: true;
    rejectRetiredLinuxVm: true;
    noOtehonRuntimeFallback: true;
  };
  expectedPhysicalHardware: {
    deviceId: string;
    cpuModel: string;
    cpuidVendor: string;
    cpuidFamily: number;
    cpuidModel: number;
    cores: number;
    threads: number;
    hypervisorPresentMustBeFalse: true;
    smbiosUuid: string;
    diskBytes: number;
    sectorFormat: "512e";
    logicalSectorBytes: 512;
    physicalSectorBytes: 4096;
    reject4Kn: true;
    gptDiskGuid: string;
    gptPartitionCount: 14;
    gpuDriver: string;
    yellowCarpBlobCount: 12;
    uefiSecureBootKeys: string[];
    allowedPhysicalNicDrivers: string[];
  };
  scorecardContract: {
    schema: string;
    requiredRowCount: 55;
    requiredWeightSum: 100;
    requiredEvidenceLevels: ["device", "release"];
  };
  physicalReceiptRequiredTopLevelFields: string[];
  thirdPartyReadbackSchema: {
    requiredFields: string[];
    digestAlgorithm: string;
    constraints: string[];
  };
  nonDestructivePreflightChecks: Array<{
    checkId: string;
    description: string;
    failClosedCondition: string;
  }>;
  physicalVerificationCommands: {
    verifyPhysicalReceipt: string;
    verifyReadinessComposite: string;
    verifyManifest: string;
    verifySecureBootEvidence: string;
    verifyGapClosureEvidence: string;
    verifyUiShellContractsEvidence: string;
    verifyCuttlefishGuiEvidence: string;
    verifyLiveOvmfSecureBootEvidence: string;
    verifyZygoteArtOracleEvidence: string;
    verifyCtsVtsOracleEvidence: string;
    verifyCometQInventoryPreflight: string;
  };
}

export interface ReadinessSuitePayload {
  schema: typeof READINESS_RECEIPT_SCHEMA;
  cidType: typeof READINESS_RECEIPT_CID_TYPE;
  mode: "dry-run" | "seal";
  evidenceLevel: "pre-hardware-composite";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  logicalSectorBytes: 512;
  physicalSectorBytes: 4096;
  reject4Kn: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  adrRefs: string[];
  sourceBindings: {
    profilePath: string;
    profileSha256: string;
    hardwarePath: string;
    hardwareSha256: string;
    liveQemuEvidencePath: string;
    liveQemuEvidenceSha256: string;
    secureBootEvidencePath: string;
    secureBootEvidenceSha256: string;
    gapClosureEvidencePath: string;
    gapClosureEvidenceSha256: string;
    uiShellContractsEvidencePath: string;
    uiShellContractsEvidenceSha256: string;
    cuttlefishGuiEvidencePath: string;
    cuttlefishGuiEvidenceSha256: string;
    liveOvmfSecureBootEvidencePath: string;
    liveOvmfSecureBootEvidenceSha256: string;
    zygoteArtOracleEvidencePath: string;
    zygoteArtOracleEvidenceSha256: string;
    ctsVtsOracleEvidencePath: string;
    ctsVtsOracleEvidenceSha256: string;
    ctsVtsWidenedEvidencePath: string;
    ctsVtsWidenedEvidenceSha256: string;
    ctsVtsK4RerunEvidencePath: string;
    ctsVtsK4RerunEvidenceSha256: string;
    ctsVtsAiueosSubjectEvidencePath: string;
    ctsVtsAiueosSubjectEvidenceSha256: string;
    ctsVtsK10CddEvidencePath: string;
    ctsVtsK10CddEvidenceSha256: string;
    ctsVtsK11FrameworkMeijiEvidencePath: string;
    ctsVtsK11FrameworkMeijiEvidenceSha256: string;
  };
  childReceipts: {
    manifest: ChildReceiptRecord;
    liveQemuDryRun: ChildReceiptRecord;
    liveQemuCommitted: ChildReceiptRecord;
    secureBootAvbDryRun: ChildReceiptRecord;
    secureBootAvbCommitted: ChildReceiptRecord;
    aospOracle: ChildReceiptRecord;
    p5AcceptQemuMimic: ChildReceiptRecord;
    p5AcceptCuttlefishDiff: ChildReceiptRecord;
    lineage24GapClosureDryRun: ChildReceiptRecord;
    lineage24GapClosureCommitted: ChildReceiptRecord;
    uiShellContractsDryRun: ChildReceiptRecord;
    uiShellContractsCommitted: ChildReceiptRecord;
    cuttlefishGuiDryRun: ChildReceiptRecord;
    cuttlefishGuiCommitted: ChildReceiptRecord;
    liveOvmfSecureBootDryRun: ChildReceiptRecord;
    liveOvmfSecureBootCommitted: ChildReceiptRecord;
    zygoteArtOracleDryRun: ChildReceiptRecord;
    zygoteArtOracleCommitted: ChildReceiptRecord;
    ctsVtsOracleDryRun: ChildReceiptRecord;
    ctsVtsOracleCommitted: ChildReceiptRecord;
    ctsVtsWidenedCommitted: ChildReceiptRecord;
    ctsVtsK4RerunCommitted: ChildReceiptRecord;
    ctsVtsAiueosSubjectCommitted: ChildReceiptRecord;
    ctsVtsK10CddCommitted: ChildReceiptRecord;
    ctsVtsK11FrameworkMeijiCommitted: ChildReceiptRecord;
  };
  gates: {
    gateA_manifest: {
      passed: true;
      manifestCid: string;
      scorecardRowCount: number;
      scorecardWeightSum: number;
      lineage24SurfaceCount: number;
      yellowCarpBlobCount: number;
      gptPartitionCount: number;
      logicalSectorBytes: 512;
      reject4Kn: true;
      uefiSecureBootKeys: string[];
      physicalScorePct: 0;
      requiresOwnerPhysicalGate: true;
    };
    gateB_liveQemu: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      committedMode: "live";
      committedStatus: string;
      evidenceLevel: "qemu";
      nvmeDiskBytes: number;
      nvmeLogicalSectorBytes: 512;
      nvmePartitionCount: 14;
      qmpPciAllRequiredDevicesPresent: true;
      qmpBlockOvmfAndNvmeVerified: true;
      ovmfBdsObserved: true;
      nvmeBootEntryObserved: true;
      dryRunNegativeSelfChecksPassed: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateC_secureBootAvb2: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      evidenceLevel: "crypto-sim";
      uefiSecureBootKeyHierarchy: string[];
      avbAbFinalActiveSlot: string;
      avbAbFailoverCount: number;
      greenCrossEgress: "off";
      credentialCardPrivateKeyExportable: false;
      zeroPrivateKeyMaterialConfirmed: true;
      totalChecksPassed: number;
      totalChecks: number;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateD_aospOracleAndLineage24Matrix: {
      passed: true;
      oracleReceiptCid: string;
      oracleMode: "validate-only";
      goldenVectorFamilyCount: number;
      goldenVectorCaseCount: number;
      goldenVectorPassedCaseCount: number;
      goldenVectorFamilyIds: string[];
      lineage24SurfaceCount: number;
      implementedInOracleOrQemuCount: number;
      remainingPreHardwareEngineeringGapCount: number;
      requiresPhysical7735hsOrThirdPartyReadbackCount: number;
      headlessProtocolContractVerifiedCount: number;
      interactiveCuttlefishGuiVerifiedCount: number;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateE_p5AcceptAndPhysicalHandoff: {
      passed: true;
      qemuMimicReceiptCid: string;
      cuttlefishDiffReceiptCid: string;
      qemuMimicEvidenceLevel: "qemu";
      cuttlefishDiffEvidenceLevel: "cuttlefish-oracle";
      handoffSchema: typeof PHYSICAL_HANDOFF_SCHEMA;
      thirdPartyReadbackRequired: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateF_lineage24GapSurfaceVerifiers: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      evidenceLevel: "protocol-verifier";
      closedGapSurfaceCount: number;
      remainingPreHardwareGapCount: number;
      preservedPhysicalOnlyCount: number;
      closedSurfaceIds: string[];
      totalPositiveChecks: number;
      totalNegativeChecks: number;
      totalChecksPassed: number;
      totalChecks: number;
      zeroPrivateKeyMaterialConfirmed: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateG_uiShellHeadlessContracts: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      evidenceLevel: "headless-protocol-contract";
      verifiedHeadlessSurfaceIds: string[];
      headlessProtocolContractVerifiedCount: number;
      interactiveCuttlefishGuiVerifiedCount: 0;
      promotesToImplementedInOracleOrQemu: false;
      totalPositiveChecks: number;
      totalNegativeChecks: number;
      totalChecksPassed: number;
      totalChecks: number;
      zeroPrivateKeyMaterialConfirmed: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateH_cuttlefishInteractiveGui: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      committedMode: "live-gad-cuttlefish";
      committedStatus: "live-cuttlefish-gui-verified";
      evidenceLevel: "cuttlefish";
      targetSerial: string;
      targetProductDevice: string;
      targetBuildRelease: string;
      verifiedInteractiveGuiSurfaceIds: string[];
      interactiveCuttlefishGuiVerifiedCount: number;
      displayBounds: string;
      webViewVersionName: string;
      screencapPngSha256: string;
      negativeSelfCheckCount: number;
      zeroRawPngCommitted: true;
      zeroPrivateKeyMaterialConfirmed: true;
      forbiddenTokensAbsent: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateI_liveOvmfSecureBoot: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      committedMode: "live-gad-kvm";
      committedStatus: "live-ovmf-secboot-3of3-verified";
      evidenceLevel: "qemu";
      keyCustodyPosture: "ZERO_PRIVATE_KEYS";
      qemuMachine: "q35,smm=on";
      liveTrialsPassedCount: 3;
      positiveSignedExecuted: true;
      negativeUnsignedRefused: true;
      negativeTamperedRefused: true;
      unsignedEfiSha256: string;
      signedEfiSha256: string;
      tamperedEfiSha256: string;
      negativeSelfCheckCount: number;
      zeroPrivateKeyMaterialConfirmed: true;
      forbiddenTokensAbsent: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateJ_zygoteArtDexOracle: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      committedMode: "live-gad-cuttlefish";
      committedStatus: "live-cuttlefish-zygote-art-dex-verified";
      evidenceLevel: "cuttlefish";
      targetSerial: string;
      targetProductDevice: string;
      targetBuildRelease: string;
      zygote64Pid: number;
      systemServerPid: number;
      appProcess64ElfMachine: number;
      aospDexVmOpcodeCount: 16;
      dalvikVmPositiveParityCount: number;
      dalvikVmNegativeRefusedCount: number;
      remoteTmpCleanupVerified: true;
      liveApkPath: string;
      liveApkHasV2AndV3Schemes: true;
      verifiedSurfaceIds: string[];
      negativeSelfCheckCount: number;
      zeroPrivateKeyMaterialConfirmed: true;
      forbiddenTokensAbsent: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
    gateK_ctsVtsDifferentialOracle: {
      passed: true;
      dryRunReceiptCid: string;
      committedReceiptCid: string;
      committedMode: "live-gad-cuttlefish";
      committedStatus: "live-cuttlefish-cts-vts-subset-verified";
      evidenceLevel: "cuttlefish";
      targetSerial: string;
      targetProductDevice: string;
      targetBuildRelease: string;
      binderServiceCount: number;
      selinuxMode: "Enforcing";
      linker64ElfMachine: number;
      libcPtTlsPresent: true;
      linkerDefaultNamespaceIsolated: true;
      dalvikvmVersionOutput: string;
      liveApkHasV2AndV3Schemes: true;
      webViewVersionName: string;
      // The baseline Green-Cross verdict read the main table only; under the
      // per-network check the recorded 6520 shape fails, so it is not counted.
      greenCrossBaselineCounted: false;
      greenCrossRouteSources: string[];
      subsetDomainCount: 4;
      passedDomainCount: 3;
      baselineK4Status: "fail";
      k4RerunReceiptCid: string;
      k4RerunReferenceBuildId: string;
      k4RerunReferenceSerial: string;
      k4RerunRuns: Array<{ runId: string; status: string; pass: number; fail: number; notRun: number }>;
      k4RecordedReplay: { serial: string; status: string; pass: number; fail: number; notRun: number };
      widenedReceiptCid: string;
      widenedReferenceBuildId: string;
      widenedReferenceSerial: string;
      widenedDomainCount: 5;
      widenedPassedDomainCount: number;
      widenedFailedDomainCount: number;
      widenedNotRunDomainCount: number;
      widenedCheckCounts: { pass: number; fail: number; notRun: number };
      widenedPerDomain: Array<{
        domainId: string;
        status: string;
        pass: number;
        fail: number;
        notRun: number;
        remainingGapBp: number;
      }>;
      widenedVerifiedSurfaceIds: string[];
      aiueosSubjectReceiptCid: string;
      aiueosSubjectKotobaCommit: string;
      aiueosSubjectKernelSha256: string;
      aiueosSubjectCheckCounts: { pass: number; fail: number; notRun: number };
      aiueosSubjectKernelLayerCheckCounts: { pass: number; fail: number; notRun: number };
      k10CddReceiptCid: string;
      k10CddReferenceBuildId: string;
      k10CddReferenceSerial: string;
      k10CddStatus: string;
      k10CddCheckCounts: { pass: number; fail: number; notRun: number };
      k11FrameworkMeijiReceiptCid: string;
      k11FrameworkMeijiReferenceBuildId: string;
      k11FrameworkMeijiReferenceSerial: string;
      k11FrameworkMeijiStatus: string;
      k11FrameworkMeijiCheckCounts: { pass: number; fail: number; notRun: number };
      verifiedSurfaceIds: string[];
      negativeSelfCheckCount: number;
      nonDestructiveReadOnly: true;
      zeroPrivateKeyMaterialConfirmed: true;
      forbiddenTokensAbsent: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    };
  };
  lineage24ConformanceMatrix: Lineage24ConformanceMatrix;
  ownerPhysicalHandoff: OwnerPhysicalHandoffSchema;
  summary: {
    allElevenGatesPassed: true;
    gateCount: 11;
    verifiedChildReceiptCount: 25;
    scorecardRowCount: 55;
    scorecardWeightSum: 100;
    lineage24SurfaceCount: 36;
    implementedInOracleOrQemuCount: number;
    remainingPreHardwareEngineeringGapCount: number;
    requiresPhysical7735hsOrThirdPartyReadbackCount: number;
    yellowCarpBlobCount: 12;
    gptPartitionCount: 14;
    goldenVectorFamilyCount: 6;
    goldenVectorCaseCount: number;
    gapVerifierClosedSurfaceCount: number;
    gapVerifierCheckCount: number;
    headlessProtocolContractVerifiedCount: number;
    interactiveCuttlefishGuiVerifiedCount: number;
    uiShellContractCheckCount: number;
    liveOvmfSecureBootTrialsPassedCount: 3;
    liveZygoteArtPositiveParityCount: number;
    liveZygoteArtNegativeRefusedCount: number;
    liveCtsVtsSubsetDomainsPassedCount: 3;
    liveCtsVtsVerifiedSurfaceCount: number;
    zeroPrivateKeyMaterialConfirmed: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface ReadinessSuiteOutput extends ReadinessSuitePayload {
  receiptCid: string;
  receiptCidType: typeof READINESS_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface RunReadinessSuiteOptions {
  repoRoot?: string;
  dryRun?: boolean;
  liveQemuEvidencePath?: string;
  secureBootEvidencePath?: string;
  gapClosureEvidencePath?: string;
  uiShellContractsEvidencePath?: string;
  cuttlefishGuiEvidencePath?: string;
  liveOvmfSecureBootEvidencePath?: string;
  zygoteArtOracleEvidencePath?: string;
  ctsVtsOracleEvidencePath?: string;
  detectQemuFn?: () => HostQemuTooling;
  keyring?: EphemeralVerificationKeyring;
  manifestOverride?: P5RamLiveManifestOutput;
  liveQemuDryRunOverride?: LiveQemuReceiptOutput;
  liveQemuCommittedOverride?: LiveQemuReceiptOutput;
  secureBootDryRunOverride?: SecureBootAvbReceiptOutput;
  secureBootCommittedOverride?: SecureBootAvbReceiptOutput;
  aospOracleOverride?: HarnessOutput;
  p5AcceptQemuMimicOverride?: P5AcceptanceOutput;
  p5AcceptCuttlefishDiffOverride?: P5AcceptanceOutput;
  gapClosureDryRunOverride?: Lineageos24GapClosureReceiptOutput;
  gapClosureCommittedOverride?: Lineageos24GapClosureReceiptOutput;
  uiShellContractsDryRunOverride?: UiShellContractsReceiptOutput;
  uiShellContractsCommittedOverride?: UiShellContractsReceiptOutput;
  cuttlefishGuiDryRunOverride?: CuttlefishGuiReceiptOutput;
  cuttlefishGuiCommittedOverride?: CuttlefishGuiReceiptOutput;
  liveOvmfSecureBootDryRunOverride?: LiveOvmfSecureBootReceiptOutput;
  liveOvmfSecureBootCommittedOverride?: LiveOvmfSecureBootReceiptOutput;
  zygoteArtOracleDryRunOverride?: ZygoteArtOracleReceiptOutput;
  zygoteArtOracleCommittedOverride?: ZygoteArtOracleReceiptOutput;
  ctsVtsOracleDryRunOverride?: CtsVtsOracleReceiptOutput;
  ctsVtsOracleCommittedOverride?: CtsVtsOracleReceiptOutput;
  ctsVtsWidenedEvidencePath?: string;
  ctsVtsWidenedCommittedOverride?: CtsVtsWidenedReceipt;
  ctsVtsK4RerunEvidencePath?: string;
  ctsVtsK4RerunCommittedOverride?: K4RerunReceipt;
  ctsVtsAiueosSubjectEvidencePath?: string;
  ctsVtsAiueosSubjectCommittedOverride?: AiueosSubjectReceipt;
  ctsVtsK10CddEvidencePath?: string;
  ctsVtsK10CddCommittedOverride?: K10CddReceipt;
  ctsVtsK11FrameworkMeijiEvidencePath?: string;
  ctsVtsK11FrameworkMeijiCommittedOverride?: K11FrameworkMeijiReceipt;
  surfacesOverride?: readonly Lineage24DifferentialSurface[];
  surfaceClassificationsOverride?: Readonly<Record<string, SurfaceClassificationRule>>;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedReadinessCliArgs {
  dryRun: boolean;
  hasExplicitWrite: boolean;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// Canonical 36-Surface LineageOS 24 Conformance Classification (Zero Inflation)
// ---------------------------------------------------------------------------

export const CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS: Readonly<
  Record<string, SurfaceClassificationRule>
> = {
  // L0: UEFI Secure Boot + AVB 2.0 + 14-part A/B boot_control (4 surfaces)
  "L0.1-uefi-secure-boot-keys": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateC_secureBootAvb2", "gateI_liveOvmfSecureBoot"],
    rationale:
      "4-tier PK-v1->KEK-v1->db-v1/db-v2 + dbx trust chain proven in Gate C crypto-sim AND real EDK2 OVMF UEFI Secure Boot positive (sbsign-signed PE32+ EFI execution) + negative (unsigned & 1-byte tampered Access Denied) proven live on gad KVM in Gate I; physical 7735HS UEFI NVRAM enrollment still requires owner gate.",
  },
  "L0.2-avb2-vbmeta-rollback": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "AVB 2.0 vbmeta_a/b RSA-2048 signature, SHA-256 partition descriptors, and monotonic rollback anti-downgrade proven in both aosp-oracle-harness Family 1 and crypto-sim. AND Gate K widened domain K8 verifies on a stock Android 17 Cuttlefish reference the vbmeta SHA-256 digest, AVB 1.x, unlocked=>orange verified-boot state consistency, and dm-verity enforcing; a locked green boot stays not-run.",
  },
  "L0.3-ab-boot-control-slot-fallback": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Deterministic A/B boot_control 3->2->1->0 tries failover to slot b, mark_boot_successful, and Ed25519 awai_boot_state seal proven in oracle Family 2 and crypto-sim. AND Gate K widened domain K8 verifies on a stock Android 17 Cuttlefish reference the A/B slot suffix, ab_update, Virtual A/B, and the IBootControl HAL.",
  },
  "L0.4-ram-live-initramfs-boot": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateB_liveQemu",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Live QEMU/OVMF enumerates 512e NVMe (AIUEOS7735HS), Gate F proves SVR4 newc CPIO initramfs framing, Bionic ELF64 ET_DYN linker64 W^X/RELRO/RUNPATH contracts, USB second-install refusal, and recovery userdata isolation, AND Gate K proves live gad Cuttlefish linker64 W^X/RELRO, libc.so PT_TLS, and isolated linker namespaces; physical 7735HS boot still requires owner gate.",
  },

  // L1: GKI x86_64/aarch64 syscall W^X (-EACCES) & capability gating (4 surfaces)
  "L1.1-gki-x86_64-syscall-abi": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "GKI x86_64 syscall dispatch and unknown-syscall -ENOSYS refusal verified in aosp-oracle-harness Family 3. AND Gate K widened domain K5 verifies on a stock Android 17 Cuttlefish reference the GKI android17 KMI release, x86_64 syscall ABI, erofs ro root, nosuid/nodev /data, hidepid /proc, and init core services from an unprivileged shell.",
  },
  "L1.2-gki-aarch64-syscall-parity": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateD_aospOracleAndLineage24Matrix"],
    rationale:
      "Dual-ISA aarch64/x86_64 syscall parity contract verified in aosp-oracle-harness Family 3.",
  },
  "L1.3-wx-mmap-mprotect-eacces": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateD_aospOracleAndLineage24Matrix"],
    rationale:
      "Strict W^X enforcement returning -EACCES on PROT_WRITE|PROT_EXEC mmap/mprotect verified in aosp-oracle-harness Family 3.",
  },
  "L1.4-capability-gate-eperm": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateD_aospOracleAndLineage24Matrix"],
    rationale:
      "Privileged syscall capability gating returning -EPERM without explicit grant verified in aosp-oracle-harness Family 3.",
  },

  // L2: NVMe 512e block layer, dm-verity, userdata encryption & Awai FS (4 surfaces)
  "L2.1-nvme-512e-sector-geometry": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateB_liveQemu", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "512e NVMe logical/physical sector geometry (512 B / 4096 B) verified live via QEMU QMP nvme0 and fail-closed 4Kn refusal across manifest, QEMU, and accept harnesses.",
  },
  "L2.2-gpt-14-partition-ab-table": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateB_liveQemu", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "Exact 256,060,514,304 B 14-partition A/B GPT image with protective MBR, primary/backup CRC32 headers, and FAT32 EFI partition built and verified live in QEMU/OVMF.",
  },
  "L2.3-dm-verity-super-ro": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves Android super lp_metadata RO binary geometry, dm-verity v1 superblock + multi-level SHA-256 Merkle root integrity (bitflip refusal), and Treble VINTF AIDL/binder compatibility matrix enforcement; physical 7735HS mount still requires owner gate.",
  },
  "L2.4-userdata-fscrypt-awai-wnfs": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Gate F proves fscrypt v2 HKDF + AES-256-GCM authenticated encryption, 3-tier KeyMint/Keystore2 hardware-backed Ed25519 attestation chain (ADR-0093 zero-secret custody), and WNFS DAG-CBOR CIDv1 block durability; physical 7735HS storage still requires owner gate. AND Gate K widened domain K9 verifies on a stock Android 17 Cuttlefish reference file-based encryption (ro.crypto.type=file, encrypted) with inlinecrypt /data.",
  },

  // L3: UEFI GOP & Radeon 680M Yellow Carp RDNA2 KMS/Vulkan display stack (3 surfaces)
  "L3.1-uefi-gop-preboot-framebuffer": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateB_liveQemu", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "Pre-boot UEFI GOP display topology (bochs-display 0x1234:0x1111 under EDK2 OVMF q35) verified live via QMP PCI inspection.",
  },
  "L3.2-yellow-carp-12-blobs-firmware": {
    category: "requiresPhysical7735hsOrThirdPartyReadback",
    evidenceGates: ["gateA_manifest", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "All 12 amdgpu/yellow_carp_*.bin blobs are pinned in manifest/hardware spec, but loading them into physical AMD Radeon 680M (Yellow Carp RDNA2) silicon strictly requires physical 7735HS hardware and third-party readback.",
  },
  "L3.3-rdna2-kms-drm-vulkan-output": {
    category: "requiresPhysical7735hsOrThirdPartyReadback",
    evidenceGates: ["gateA_manifest", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "RDNA2 KMS/DRM modesetting, physical display hotplug survival, external display scaling, and hardware audio output cannot be emulated by QEMU bochs-display and strictly require physical 7735HS readback.",
  },

  // L4: Ethernet (r8169 / e1000e / igc), DHCP & Green-Cross egress-off policy (3 surfaces)
  "L4.1-realtek-r8169-physical-nic": {
    category: "requiresPhysical7735hsOrThirdPartyReadback",
    evidenceGates: ["gateA_manifest", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "Realtek r8169 primary physical GbE driver bring-up and real link DHCP lease strictly require physical 7735HS hardware and third-party readback.",
  },
  "L4.2-intel-e1000e-igc-nic": {
    category: "requiresPhysical7735hsOrThirdPartyReadback",
    evidenceGates: ["gateA_manifest", "gateB_liveQemu", "gateE_p5AcceptAndPhysicalHandoff"],
    rationale:
      "QEMU verifies e1000e PCI presence (0x8086:0x10d3) and PXE fallback, but physical Intel igc NIC, Wi-Fi (F3), and Bluetooth (F6) verification strictly require physical 7735HS hardware and third-party readback.",
  },
  "L4.3-green-cross-default-egress-off": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateB_liveQemu", "gateC_secureBootAvb2", "gateK_ctsVtsDifferentialOracle"],
    rationale:
      "Green-Cross ADR-2608130100 fail-closed egress='off' and zero unreviewed fallback proven in 5-way custody verifier, QEMU user-net restrict=on, AND the 2026-12-29 isolated Awai OS / LineageOS 24 Cuttlefish K4 re-run (127.0.0.1:6521, WebView 157.0.8103.78, as-booted 8/0/0 + egress-off-control 8/0/0 across main table, all routing tables, and ConnectivityService per-network routes). The 2026-12-16 6520 baseline K4 Green-Cross verdict remains voided (greenCrossBaselineCounted=false).",
  },

  // L5: Binder IPC Parcel framing, SELinux -> kotoba.grant default-deny & Credential Cards (4 surfaces)
  "L5.1-binder-parcel-ipc-framing": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateD_aospOracleAndLineage24Matrix", "gateK_ctsVtsDifferentialOracle"],
    rationale:
      "Binder IPC Parcel header framing and transaction boundary verification proven in aosp-oracle-harness Family 4 AND live gad Cuttlefish 365-service Binder registry inspection (Gate K).",
  },
  "L5.2-selinux-enforcing-baseline": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "SELinux Enforcing context intersection mapped to kotoba.grant capability policy proven in oracle Family 4, 5-way Green-Cross verifier, AND live gad Cuttlefish getenforce=Enforcing + u:r:shell:s0 parity (Gate K).",
  },
  "L5.3-kotoba-grant-default-deny": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "kotoba.grant default-deny permission broker (data-not-authority) proven in oracle Family 4, 5-way Green-Cross verifier, AND live gad Cuttlefish Binder/SELinux default-deny differential checks (Gate K).",
  },
  "L5.4-credential-cards-keystore": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "ADR-0093 Credential Cards keystore-bound Ed25519 attestation, raw-key export refusal, and zero-secret receipt guard proven in oracle Family 4 and crypto-sim. AND Gate K widened domain K9 verifies on a stock Android 17 Cuttlefish reference the Keystore2/KeyMint/RKP/Gatekeeper/SecureClock/SharedSecret HAL stack; hardware TEE key custody stays not-run.",
  },

  // L6: APK Signing Block v2 framing & DEX (035/039/041) verification (3 surfaces)
  "L6.1-apk-sig-block-v2-framing": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateD_aospOracleAndLineage24Matrix",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "APK Signing Block v2 magic, scheme ID 0x7109871a, size-header match, and tamper refusal proven in aosp-oracle-harness Family 5 AND live Cuttlefish pm + v2/v3 APK Signing Block inspection (Gate J & Gate K).",
  },
  "L6.2-dex-035-039-041-adler32": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateD_aospOracleAndLineage24Matrix",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "DEX 035/039/041 magic, file_size, and Adler-32 integrity plus live gad Cuttlefish dalvikvm64 bit-exact execution parity against 16-opcode aosp_dex_art_vm (5/5 positive, 4/4 negative fail-closed) proven in oracle Family 6, Gate J, AND Gate K.",
  },
  "L6.3-art-kotoba-isolation-boundary": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateD_aospOracleAndLineage24Matrix",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Gate F proves ART OAT/VDEX/DEX 041 alignment and AWAI-160 / ADR-0026 D18 Kotoba/Amu selfhost isolation AND Gate J + Gate K verify live gad Cuttlefish zygote64/system_server privilege topology, app_process64/linker64 ELF64, and dalvikvm64 differential isolation with zero Otehon runtime fallback.",
  },

  // L7: SurfaceFlinger / Wayland-HWC compositor & input pipeline (3 surfaces)
  "L7.1-surfaceflinger-wayland-hwc": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Gate F proves SurfaceFlinger BufferQueue slot FSM, 64B-aligned sealed DMA-BUF W^X framebuffers, HWComposer viewport-clipped damage rects, cross-UID isolation, and monotonic Wayland wl_surface commit serials AND Gate K verifies live gad Cuttlefish SurfaceFlinger HWC display 0 + 1920x1080 display bounds; physical RDNA2 display output stays gated at L3.3.",
  },
  "L7.2-input-kbd-pointer-ime-jp": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui",
    ],
    rationale:
      "Gate G proves headless evdev/HID/touchpad/UTF-8/Japanese IME protocol contracts AND Gate H proves live Android 17 Awai OS Cuttlefish (vsoc_x86_64_only, 127.0.0.1:6520) SurfaceFlinger/HWComposer active layers, input/IME layers, active display bounds/refresh, and non-blank PNG screencap metadata (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
  },
  "L7.3-clipboard-dnd-a11y-scaling": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves permissioned focused clipboard & ADR-0093 MIME filtering, narrowed DnD URI grants, WCAG 2.1 contrast/a11y tree acyclicity, and AudioFlinger/TinyALSA/MediaCodec bounded ring-buffer zero-C sandbox invariants.",
  },

  // L8: SystemServer (AMS/WMS/PMS/IMS/Power/Connectivity) & LineageOS 24 extensions (4 surfaces)
  "L8.1-ams-wms-window-lifecycle": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Gate F proves Android init.rc service parsing, root/CAP_SYS_ADMIN refusal, five-way capability grant intersection, AMS Activity lifecycle FSM, and WMS anti-tapjacking overlay enforcement. AND Gate K widened domain K7 verifies on a stock Android 17 Cuttlefish reference the persistent system_server (UID 1000), WMS default display 0, and PMS system packages.",
  },
  "L8.2-pms-ims-power-connectivity": {
    category: "requiresPhysical7735hsOrThirdPartyReadback",
    evidenceGates: [
      "gateA_manifest",
      "gateE_p5AcceptAndPhysicalHandoff",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "ACPI suspend/resume (I1) and battery/power management (I2) on AMD Ryzen 7 7735HS strictly require physical 7735HS hardware and third-party readback. Gate K widened domain K7 verifies PowerManager wakefulness and PMS on a stock Android 17 Cuttlefish reference only; physical I1/I2 stay owner-gated.",
  },
  "L8.3-lineage-sdk-trust-privacy": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves LineageOS 24 Trust GREEN & Privacy Guard default-deny semantics plus Netd DNS-over-TLS (RFC 7858 TLS 1.3 SPKI pin) and eBPF default-DROP egress-off bytecode verification (ADR-2608130100).",
  },
  "L8.4-seedvault-lineage-updater": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateC_secureBootAvb2", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves APEX/PackageManager ZIP CRC-32 + Ed25519 signature & anti-downgrade gate, Seedvault AES-256-GCM encrypted backup chunks, and LineageOS CrAU v2 signed A/B OTA payload verification.",
  },

  // L9: Awai Home, Itonami Store, Manimani Bots, Green-Cross & Credential Cards (4 surfaces)
  "L9.1-awai-home-meiji-shell": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui",
    ],
    rationale:
      "Gate G proves Awai Home (network.awai.home) headless Meiji launcher/dock/notification/settings 5-way capability grant contracts AND Gate H proves live Android 17 Awai OS Cuttlefish (127.0.0.1:6520) active com.android.systemui, network.awai.home, com.android.launcher3 processes, packages, and live window focus (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
  },
  "L9.2-itonami-store-signed-cid": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves Itonami Store (network.awai.store) DAG-CBOR CIDv1 content-addressed admission, Ed25519 publisher trust & CRL revocation, capability budget enforcement, and Green-Cross egress-off checks.",
  },
  "L9.3-manimani-bots-workspace": {
    category: "implementedInOracleOrQemu",
    evidenceGates: ["gateA_manifest", "gateF_lineage24GapSurfaceVerifiers"],
    rationale:
      "Gate F proves Manimani Bots (network.itonami.app) OSDK Decision Receipt DAG-CBOR hash-chain continuity, Ed25519 signatures, strict requiresOwner=true isolation, ADR-0093 zero-secret custody, and Green-Cross egress-off.",
  },
  "L9.4-browser-cssom-dapp-launch": {
    category: "implementedInOracleOrQemu",
    evidenceGates: [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui",
      "gateK_ctsVtsDifferentialOracle",
    ],
    rationale:
      "Gate G proves shared Browser/WebView 157 headless HTTPS/CSP/file-picker/codec/Green-Cross contracts AND Gate H + Gate K prove live Android 17 Awai OS Cuttlefish (127.0.0.1:6520) com.android.webview 157.x valid provider, org.chromium.webview_shell, and sandboxed WebView renderer processes (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
  },
};

// ---------------------------------------------------------------------------
// Utility & Anti-Conflation / Invariant Guards
// ---------------------------------------------------------------------------

function sha256Utf8(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((tok) => lower === tok || lower.includes(tok)) ||
    lower.includes("linux")
  );
}

function isForbiddenPhysicalHost(raw: string): boolean {
  const lower = raw.toLowerCase();
  return FORBIDDEN_PHYSICAL_HOST_TOKENS.some((tok) => lower.includes(tok));
}

export function assertValidCidV1Format(cid: unknown, context: string): string {
  if (typeof cid !== "string" || !CIDV1_BASE32_REGEX.test(cid)) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `${context}: invalid DAG-CBOR CIDv1 string '${String(cid)}'.`,
    );
  }
  return cid;
}

export function assertStrictPreHardwarePhysicalGate(
  gate: {
    evidenceLevel?: unknown;
    physicalScorePct?: unknown;
    strictHardwareVerified?: unknown;
    physicalAcceptanceClaimed?: unknown;
    requiresOwnerPhysicalGate?: unknown;
  },
  context: string,
): void {
  if (gate.evidenceLevel === "device" || gate.evidenceLevel === "release") {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: pre-hardware readiness suite cannot emit physical evidenceLevel='${String(gate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalScorePct must remain strictly 0 without physical 7735HS hardware + third-party readback (KOTOBA-296); got ${String(gate.physicalScorePct)}.`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: strictHardwareVerified must remain strictly false in pre-hardware readiness suite (KOTOBA-296); got ${String(gate.strictHardwareVerified)}.`,
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalAcceptanceClaimed must remain strictly false in pre-hardware readiness suite (KOTOBA-296); got ${String(gate.physicalAcceptanceClaimed)}.`,
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: requiresOwnerPhysicalGate must remain strictly true fail-closed (KOTOBA-296 / KOTOBA-1036); got ${String(gate.requiresOwnerPhysicalGate)}.`,
    );
  }
}

export function assertStrict512eSectorSize(logicalSectorBytes: unknown, context: string): void {
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new P5ReadinessSuiteError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `${context}: only 512e logical sectors (logicalSectorBytes=512) are permitted; got ${String(logicalSectorBytes)} (4Kn / non-512e refused fail-closed).`,
    );
  }
}

export function assertStrictAndroidVmKind(vmKind: unknown, noLinuxVmPremise: unknown, context: string): void {
  if (
    vmKind !== "awai-vm-android" ||
    noLinuxVmPremise !== true ||
    isRetiredLinuxVmValue(vmKind)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `${context}: only Android OS VM (vmKind='awai-vm-android', noLinuxVmPremise=true) is permitted; retired awai-vm-linux / Lima Linux premises are forbidden (ADR-0011). Got vmKind=${String(vmKind)}, noLinuxVmPremise=${String(noLinuxVmPremise)}.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Child Receipt Verifiers (Cryptographic DAG-CBOR CIDv1 Re-Computation)
// ---------------------------------------------------------------------------

export function buildLiveQemuCanonicalPayloadForCid(
  receipt: LiveQemuReceiptOutput,
): Record<string, DagCborValue> {
  return {
    schema: receipt.schema,
    cidType: receipt.receiptCidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
    vmKind: receipt.vmKind,
    noAospRuntimeFallback: receipt.noAospRuntimeFallback,
    runtimeFallbackToLineageOs: receipt.runtimeFallbackToLineageOs,
    noLinuxVmPremise: receipt.noLinuxVmPremise,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    crossVerification: receipt.crossVerification as unknown as DagCborValue,
    nvme512eGpt: receipt.nvme512eGpt as unknown as DagCborValue,
    liveExecution: receipt.liveExecution as unknown as DagCborValue,
    dryRunSelfChecks: receipt.dryRunSelfChecks as unknown as DagCborValue,
    note: receipt.note,
  };
}

export function verifyLiveQemuChildReceipt(
  receipt: LiveQemuReceiptOutput,
  options: {
    context: string;
    expectedManifestCid: string;
    expectedProfileSha256: string;
    expectedHardwareSha256: string;
    requireLiveExecution: boolean;
  },
): { verified: true; receiptCid: string; dagCborSha256: string; dagCborByteLength: number } {
  const { context } = options;
  if (!receipt || typeof receipt !== "object" || receipt.schema !== "aiueos.7735hs-live-qemu-ovmf-receipt.v1") {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: unexpected Live QEMU receipt schema '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  assertStrictPreHardwarePhysicalGate(receipt, context);
  if (receipt.evidenceLevel !== "qemu") {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: Live QEMU receipt must carry evidenceLevel='qemu'; got '${String(receipt.evidenceLevel)}'.`,
    );
  }
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new P5ReadinessSuiteError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      `${context}: Live QEMU receipt violates Otehon non-fallback invariant.`,
    );
  }

  assertStrict512eSectorSize(receipt.nvme512eGpt?.logicalSectorBytes, `${context}.nvme512eGpt`);
  if (
    receipt.nvme512eGpt?.valid !== true ||
    receipt.nvme512eGpt.physicalSectorBytes !== EXPECTED_PHYSICAL_SECTOR_BYTES ||
    receipt.nvme512eGpt.partitionCount !== EXPECTED_GPT_PARTITION_COUNT ||
    receipt.nvme512eGpt.diskBytes !== EXPECTED_DISK_BYTES
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_GPT_GEOMETRY_MISMATCH",
      `${context}: Live QEMU 512e 14-part GPT summary invalid.`,
    );
  }

  if (
    receipt.crossVerification?.manifestCid !== options.expectedManifestCid ||
    receipt.crossVerification?.profileSha256 !== options.expectedProfileSha256 ||
    receipt.crossVerification?.hardwareSha256 !== options.expectedHardwareSha256
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: crossVerification bindings (manifestCid/profileSha256/hardwareSha256) do not match canonical repo sources.`,
    );
  }

  const canonical = buildLiveQemuCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `${context}: DAG-CBOR CIDv1 tamper detected: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  const checks = receipt.dryRunSelfChecks;
  if (
    !checks?.rejected4KnSectorSize ||
    !checks.rejectedRetiredLinuxVm ||
    !checks.rejectedPhysicalScorePromotion ||
    !checks.qmpParserSelfCheckPassed
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: Live QEMU fail-closed dryRunSelfChecks did not all pass.`,
    );
  }

  if (options.requireLiveExecution) {
    const exec = receipt.liveExecution;
    if (
      receipt.mode !== "live" ||
      !exec?.executed ||
      exec.status !== "live-qmp-verified" ||
      !exec.pciTopology?.allRequiredDevicesPresent ||
      !exec.blockDevices?.hasOvmfPflashReadOnly ||
      !exec.blockDevices?.hasNvme0Raw ||
      !exec.serial?.ovmfBdsObserved ||
      !exec.serial?.nvmeBootEntryObserved
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_CHILD_RECEIPT_INVALID",
        `${context}: committed live QEMU/OVMF receipt missing required live QMP/PCI/block/serial verifications.`,
      );
    }
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
  };
}

export function verifySecureBootChildReceipt(
  receipt: SecureBootAvbReceiptOutput,
  options: { repoRoot: string; context: string; expectedManifestCid: string },
): { verified: true; receiptCid: string; dagCborSha256: string; dagCborByteLength: number } {
  const { repoRoot, context, expectedManifestCid } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifySecureBootAvbReceipt(receipt, { repoRoot });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Secure Boot receipt manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Secure Boot receipt did not confirm zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
  };
}

export function verifyAospOracleChildReceipt(
  output: HarnessOutput,
  context: string,
): { verified: true; receiptCid: string; dagCborSha256: string; dagCborByteLength: number } {
  if (!output || typeof output !== "object" || !output.payload) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: missing AOSP oracle receipt payload.`,
    );
  }

  const p = output.payload;
  if (p.schema !== "aiueos.compat-oracle-receipt.v1") {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: unexpected AOSP oracle schema '${String(p.schema)}'.`,
    );
  }

  assertStrictAndroidVmKind(p.vmKind, p.invariants?.linuxVmPremiseAllowed === false, context);
  if (
    p.invariants?.otehonRuntimeFallback !== false ||
    p.invariants?.countQemuAsCts !== false ||
    p.invariants?.unverifiedEqualsUnachieved !== true ||
    p.invariants?.secretsIncluded !== false
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: AOSP oracle invariants failed anti-conflation/non-fallback/zero-secret check.`,
    );
  }

  const recomputed = computeDagCborCidV1(p as unknown as DagCborValue);
  if (
    recomputed.cid !== output.receiptCid ||
    recomputed.sha256Hex !== output.dagCborSha256 ||
    recomputed.cborBytes.length !== output.dagCborByteLength
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `${context}: AOSP oracle DAG-CBOR CIDv1 tamper detected: stored=${output.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  const gv = p.goldenVectors;
  if (
    !gv?.allPassed ||
    gv.familyCount !== EXPECTED_GOLDEN_VECTOR_FAMILY_COUNT ||
    gv.families.length !== EXPECTED_GOLDEN_VECTOR_FAMILY_COUNT ||
    gv.passedCaseCount !== gv.caseCount ||
    gv.caseCount <= 0
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_GOLDEN_VECTORS_FAILED",
      `${context}: expected all ${EXPECTED_GOLDEN_VECTOR_FAMILY_COUNT} Golden Differential Vector Families to pass.`,
    );
  }

  return {
    verified: true,
    receiptCid: output.receiptCid,
    dagCborSha256: output.dagCborSha256,
    dagCborByteLength: output.dagCborByteLength,
  };
}

export function verifyP5AcceptChildReceipt(
  output: P5AcceptanceOutput,
  expectedMode: "qemu-mimic" | "cuttlefish-diff",
  context: string,
): { verified: true; receiptCid: string; dagCborSha256: string; dagCborByteLength: number } {
  if (!output || typeof output !== "object" || !output.payload) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: missing p5-7735hs-accept output payload.`,
    );
  }
  if (output.mode !== expectedMode) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: expected mode='${expectedMode}', got '${String(output.mode)}'.`,
    );
  }

  const expectedEvidenceLevel = expectedMode === "qemu-mimic" ? "qemu" : "cuttlefish-oracle";
  if (output.evidenceLevel !== expectedEvidenceLevel) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: expected evidenceLevel='${expectedEvidenceLevel}', got '${String(output.evidenceLevel)}'.`,
    );
  }
  if (output.physicalScorePct !== 0 || output.physicalAcceptanceClaimed !== false) {
    throw new P5ReadinessSuiteError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: pre-hardware p5-7735hs-accept must enforce physicalScorePct=0 and physicalAcceptanceClaimed=false (KOTOBA-296).`,
    );
  }

  const recomputed = computeDagCborCidV1(output.payload);
  if (
    recomputed.cid !== output.receiptCid ||
    recomputed.sha256Hex !== output.dagCborSha256 ||
    recomputed.cborBytes.length !== output.dagCborByteLength
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `${context}: p5-7735hs-accept DAG-CBOR CIDv1 tamper detected: stored=${output.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  return {
    verified: true,
    receiptCid: output.receiptCid,
    dagCborSha256: output.dagCborSha256,
    dagCborByteLength: output.dagCborByteLength,
  };
}

export function verifyGapClosureChildReceipt(
  receipt: Lineageos24GapClosureReceiptOutput,
  options: { repoRoot: string; context: string; expectedManifestCid: string },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  verifiedClosedSurfaceIds: ReadonlySet<string>;
} {
  const { repoRoot, context, expectedManifestCid } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifyLineageos24GapClosureReceipt(receipt, { repoRoot });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gap-closure receipt manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Gap-closure receipt did not confirm zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  const verifiedClosedSurfaceIds = new Set<string>(
    receipt.surfaceResults.filter((s) => s.passed).map((s) => s.surfaceId),
  );

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    verifiedClosedSurfaceIds,
  };
}

export function verifyUiShellContractsChildReceipt(
  receipt: UiShellContractsReceiptOutput,
  options: { repoRoot: string; context: string; expectedManifestCid: string },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  verifiedHeadlessSurfaceIds: ReadonlySet<string>;
} {
  const { repoRoot, context, expectedManifestCid } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifyLineageos24UiShellContractsReceipt(receipt, { repoRoot });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_ANTI_INFLATION_GUI_UNVERIFIED") {
      throw new P5ReadinessSuiteError("ERR_ANTI_INFLATION_GUI_UNVERIFIED", `${context}: ${msg}`);
    }
    if (errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gate G UI/Shell contracts manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Gate G receipt did not confirm zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  const verifiedHeadlessSurfaceIds = new Set<string>(
    receipt.surfaceResults
      .filter(
        (s) =>
          s.passed &&
          s.headlessProtocolContractVerified === true &&
          s.interactiveCuttlefishGuiVerified === false &&
          s.gapVerifierChecksPassed === true &&
          s.promotesToImplementedInOracleOrQemu === false,
      )
      .map((s) => s.surfaceId),
  );

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    verifiedHeadlessSurfaceIds,
  };
}

export function verifyCuttlefishGuiChildReceipt(
  receipt: CuttlefishGuiReceiptOutput,
  options: {
    repoRoot: string;
    context: string;
    expectedManifestCid: string;
    requireLiveExecution: boolean;
  },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  verifiedInteractiveGuiSurfaceIds: ReadonlySet<string>;
} {
  const { repoRoot, context, expectedManifestCid, requireLiveExecution } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifyCuttlefishInteractiveGuiReceipt(receipt, { repoRoot, requireLiveExecution });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_ADR0093_SECRET_LEAK_DETECTED" || errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gate H Cuttlefish GUI receipt manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Gate H receipt did not confirm zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  const verifiedInteractiveGuiSurfaceIds = new Set<string>(
    receipt.liveExecution.executed ? receipt.liveExecution.verifiedSurfaceIds : [],
  );

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    verifiedInteractiveGuiSurfaceIds,
  };
}

export function verifyLiveOvmfSecureBootChildReceipt(
  receipt: LiveOvmfSecureBootReceiptOutput,
  options: {
    repoRoot: string;
    context: string;
    expectedManifestCid: string;
    requireLiveExecution: boolean;
  },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  liveTrialsPassedCount: 0 | 3;
} {
  const { repoRoot, context, expectedManifestCid, requireLiveExecution } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifyLiveOvmfSecureBootReceipt(receipt, { repoRoot, requireLiveExecution });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_ADR0093_SECRET_LEAK_DETECTED" || errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gate I live OVMF Secure Boot manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (
    receipt.keyCustodyPosture !== "ZERO_PRIVATE_KEYS" ||
    receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Gate I receipt did not confirm ZERO_PRIVATE_KEYS custody.`,
    );
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    liveTrialsPassedCount: receipt.summary.liveTrialsPassedCount,
  };
}

export function verifyZygoteArtOracleChildReceipt(
  receipt: ZygoteArtOracleReceiptOutput,
  options: {
    repoRoot: string;
    context: string;
    expectedManifestCid: string;
    requireLiveExecution: boolean;
  },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  verifiedSurfaceIds: ReadonlySet<string>;
} {
  const { repoRoot, context, expectedManifestCid, requireLiveExecution } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  try {
    assertNoSecretMaterialInReceipt(receipt);
    verifyZygoteArtDexOracleReceipt(receipt, { repoRoot, requireLiveExecution });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_ADR0093_SECRET_LEAK_DETECTED" || errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gate J Zygote/ART oracle manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_SECRET_LEAK",
      `${context}: Gate J receipt did not confirm zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  const verifiedSurfaceIds = new Set<string>(
    receipt.liveExecution.executed ? receipt.liveExecution.verifiedSurfaceIds : [],
  );

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    verifiedSurfaceIds,
  };
}

export function verifyCtsVtsOracleChildReceipt(
  receipt: CtsVtsOracleReceiptOutput,
  options: {
    repoRoot: string;
    context: string;
    expectedManifestCid: string;
    requireLiveExecution: boolean;
  },
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  dagCborByteLength: number;
  verifiedSurfaceIds: ReadonlySet<string>;
} {
  const { repoRoot, context, expectedManifestCid, requireLiveExecution } = options;
  assertStrictPreHardwarePhysicalGate(receipt, context);
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, context);

  let countedSurfaceIds: string[] = [];
  try {
    assertNoSecretMaterialInReceipt(receipt);
    countedSurfaceIds = verifyCtsVtsDifferentialOracleReceipt(receipt, {
      repoRoot,
      requireLiveExecution,
    }).countedSurfaceIds;
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_RECEIPT_CID_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `${context}: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `${context}: ${msg}`);
    }
    if (errCode === "ERR_ADR0093_SECRET_LEAK_DETECTED" || errCode === "ERR_RECEIPT_SECRET_LEAK") {
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", `${context}: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `${context}: ${msg}`);
  }

  if (receipt.crossVerification.manifestCid !== expectedManifestCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      `${context}: Gate K CTS/VTS oracle manifestCid mismatch (${receipt.crossVerification.manifestCid} !== ${expectedManifestCid}).`,
    );
  }
  if (
    receipt.nonDestructiveReadOnly !== true ||
    receipt.summary?.zeroPrivateKeyMaterialConfirmed !== true
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `${context}: Gate K receipt did not confirm nonDestructiveReadOnly=true and zeroPrivateKeyMaterialConfirmed=true.`,
    );
  }

  // Only surfaces whose checks still hold count: a main-table-only Green-Cross
  // verdict does not back L4.3 (KOTOBA-1045).
  const verifiedSurfaceIds = new Set<string>(receipt.liveExecution.executed ? countedSurfaceIds : []);

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    dagCborByteLength: receipt.dagCborByteLength,
    verifiedSurfaceIds,
  };
}

// ---------------------------------------------------------------------------
// 36-Surface LineageOS 24 Conformance Matrix Builder & Fail-Closed Validator
// ---------------------------------------------------------------------------

const VALID_CONFORMANCE_CATEGORIES = new Set<Lineage24ConformanceCategory>([
  "implementedInOracleOrQemu",
  "remainingPreHardwareEngineeringGap",
  "requiresPhysical7735hsOrThirdPartyReadback",
]);
const CANONICAL_PHYSICAL_ONLY_SURFACE_SET = new Set<string>(PHYSICAL_ONLY_SURFACE_IDS);
const CANONICAL_UI_SHELL_HEADLESS_SURFACE_SET = new Set<string>(UI_SHELL_HEADLESS_SURFACE_IDS);

export function buildAndValidateLineage24ConformanceMatrix(
  bundle: LoadedProfileBundle,
  surfaces: readonly Lineage24DifferentialSurface[],
  goldenFamilies: readonly VectorFamilyResult[],
  classifications: Readonly<Record<string, SurfaceClassificationRule>> = CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
  verifiedGapSurfaceIds: ReadonlySet<string> = new Set(CLOSED_LINEAGE24_GAP_SURFACE_IDS),
  verifiedHeadlessUiShellSurfaceIds: ReadonlySet<string> = new Set(UI_SHELL_HEADLESS_SURFACE_IDS),
  verifiedInteractiveCuttlefishGuiSurfaceIds: ReadonlySet<string> = new Set(
    CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS,
  ),
  liveOvmfSecureBootVerified: boolean = true,
  verifiedZygoteArtOracleSurfaceIds: ReadonlySet<string> = new Set(ZYGOTE_ART_ORACLE_SURFACE_IDS),
  verifiedCtsVtsOracleSurfaceIds: ReadonlySet<string> = new Set([
    ...CTS_VTS_ORACLE_SURFACE_IDS,
    ...CTS_VTS_WIDENED_SURFACE_IDS,
  ]),
): Lineage24ConformanceMatrix {
  if (!Array.isArray(surfaces) || surfaces.length !== EXPECTED_LINEAGE24_SURFACE_COUNT) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      `36-surface LineageOS 24 conformance matrix requires exactly ${EXPECTED_LINEAGE24_SURFACE_COUNT} surfaces; got ${Array.isArray(surfaces) ? surfaces.length : "invalid"}.`,
    );
  }

  const canonicalIds = new Set(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.map((s) => s.id));
  const seenIds = new Set<string>();
  const familyStatusById = new Map<string, boolean>(
    goldenFamilies.map((f) => [f.familyId, f.passed]),
  );

  const entries: Lineage24ConformanceEntry[] = [];
  const byCategory: Lineage24ConformanceMatrix["byCategory"] = {
    implementedInOracleOrQemu: [],
    remainingPreHardwareEngineeringGap: [],
    requiresPhysical7735hsOrThirdPartyReadback: [],
  };

  for (const s of surfaces) {
    if (typeof s.id !== "string" || !canonicalIds.has(s.id) || seenIds.has(s.id)) {
      throw new P5ReadinessSuiteError(
        "ERR_LINEAGE24_SURFACE_MISSING",
        `Unknown or duplicate LineageOS 24 surface id in conformance matrix: '${String(s.id)}'.`,
      );
    }
    seenIds.add(s.id);

    if (s.physicalScorePct !== 0 || s.requiresOwnerPhysicalGate !== true) {
      throw new P5ReadinessSuiteError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Surface ${s.id} must enforce physicalScorePct=0 and requiresOwnerPhysicalGate=true (zero score inflation).`,
      );
    }

    const rule = classifications[s.id];
    if (!rule || !VALID_CONFORMANCE_CATEGORIES.has(rule.category)) {
      throw new P5ReadinessSuiteError(
        "ERR_LINEAGE24_SURFACE_MISSING",
        `Surface ${s.id} is missing a valid conformance matrix classification.`,
      );
    }

    // Fail-closed KOTOBA-296 guard: the 5 physical-7735HS-only surfaces can NEVER be promoted pre-hardware
    if (
      CANONICAL_PHYSICAL_ONLY_SURFACE_SET.has(s.id) &&
      rule.category !== "requiresPhysical7735hsOrThirdPartyReadback"
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `KOTOBA-296: physical-hardware-only surface '${s.id}' must remain classified as 'requiresPhysical7735hsOrThirdPartyReadback'; got '${rule.category}'.`,
      );
    }

    // Fail-closed Gate F backing guard: any surface claiming Gate F closure MUST have an executed passing receipt
    if (
      rule.category === "implementedInOracleOrQemu" &&
      rule.evidenceGates.includes("gateF_lineage24GapSurfaceVerifiers") &&
      !verifiedGapSurfaceIds.has(s.id)
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_GAP_VERIFIER_MISSING_RECEIPT",
        `Surface '${s.id}' claims Gate F gap-surface verification without an executed passing verifier receipt.`,
      );
    }

    // Fail-closed KOTOBA-296 anti-inflation guard: the 3 interactive UI/Shell/WebView surfaces
    // (L7.2, L9.1, L9.4) CANNOT be promoted into implementedInOracleOrQemu unless backed by an
    // executed passing Gate H live interactive Cuttlefish GUI receipt (interactiveCuttlefishGuiVerified=true)
    const claimsGateH = rule.evidenceGates.includes("gateH_cuttlefishInteractiveGui");
    const hasVerifiedGateH = verifiedInteractiveCuttlefishGuiSurfaceIds.has(s.id);
    if (claimsGateH && !hasVerifiedGateH) {
      throw new P5ReadinessSuiteError(
        "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
        `Surface '${s.id}' claims Gate H interactive Cuttlefish GUI verification without an executed passing live Gate H receipt.`,
      );
    }
    if (
      CANONICAL_UI_SHELL_HEADLESS_SURFACE_SET.has(s.id) &&
      rule.category === "implementedInOracleOrQemu" &&
      (!claimsGateH || !hasVerifiedGateH)
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
        `KOTOBA-296 anti-inflation: interactive UI/Shell/WebView surface '${s.id}' cannot be promoted to 'implementedInOracleOrQemu' without live interactive Cuttlefish GUI verification (gateH_cuttlefishInteractiveGui).`,
      );
    }

    // Fail-closed Gate I backing guard: claiming Gate I live OVMF Secure Boot requires passing live receipt
    if (
      rule.evidenceGates.includes("gateI_liveOvmfSecureBoot") &&
      !liveOvmfSecureBootVerified
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_CHILD_RECEIPT_INVALID",
        `Surface '${s.id}' claims Gate I live OVMF Secure Boot verification without an executed passing Gate I receipt.`,
      );
    }

    // Fail-closed Gate J backing guard: claiming Gate J live Cuttlefish Zygote/ART/DEX/APK oracle requires passing live receipt
    if (
      rule.evidenceGates.includes("gateJ_zygoteArtDexOracle") &&
      !verifiedZygoteArtOracleSurfaceIds.has(s.id)
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_CHILD_RECEIPT_INVALID",
        `Surface '${s.id}' claims Gate J live Cuttlefish Zygote/ART/DEX/APK verification without an executed passing Gate J receipt.`,
      );
    }

    // Fail-closed Gate K backing guard: claiming Gate K live Cuttlefish CTS/VTS oracle requires passing live receipt
    if (
      rule.evidenceGates.includes("gateK_ctsVtsDifferentialOracle") &&
      !verifiedCtsVtsOracleSurfaceIds.has(s.id)
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_CHILD_RECEIPT_INVALID",
        `Surface '${s.id}' claims Gate K live Cuttlefish CTS/VTS verification without an executed passing Gate K receipt.`,
      );
    }

    // Fail-closed Gate G backing guard: any surface claiming Gate G headless contract verification MUST have an executed passing receipt
    if (
      rule.evidenceGates.includes("gateG_uiShellHeadlessContracts") &&
      !verifiedHeadlessUiShellSurfaceIds.has(s.id)
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_GAP_VERIFIER_MISSING_RECEIPT",
        `Surface '${s.id}' claims Gate G headless protocol contract verification without an executed passing verifier receipt.`,
      );
    }

    let oracleVectorFamilyPassed: boolean | null = null;
    if (s.oracleVectorFamily !== null) {
      const passed = familyStatusById.get(s.oracleVectorFamily);
      if (passed !== true) {
        throw new P5ReadinessSuiteError(
          "ERR_GOLDEN_VECTORS_FAILED",
          `Surface ${s.id} references oracle vector family '${s.oracleVectorFamily}' which did not pass.`,
        );
      }
      oracleVectorFamilyPassed = true;
    }

    const headlessProtocolContractVerified =
      rule.evidenceGates.includes("gateG_uiShellHeadlessContracts") &&
      verifiedHeadlessUiShellSurfaceIds.has(s.id);
    const interactiveCuttlefishGuiVerified = claimsGateH && hasVerifiedGateH;
    const gapVerifierChecksPassed =
      (rule.evidenceGates.includes("gateF_lineage24GapSurfaceVerifiers") &&
        verifiedGapSurfaceIds.has(s.id)) ||
      headlessProtocolContractVerified ||
      interactiveCuttlefishGuiVerified;

    byCategory[rule.category].push(s.id);
    entries.push({
      id: s.id,
      layer: s.layer,
      parentSurfaceId: s.parentSurfaceId,
      title: s.title,
      otehonOracleRef: s.otehonOracleRef,
      category: rule.category,
      oracleVectorFamily: s.oracleVectorFamily,
      oracleVectorFamilyPassed,
      evidenceGates: [...rule.evidenceGates],
      mappedScorecardRows: [...s.mappedScorecardRows],
      rationale: rule.rationale,
      headlessProtocolContractVerified,
      interactiveCuttlefishGuiVerified,
      gapVerifierChecksPassed,
      countsTowardPhysicalP5Score: false,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    });
  }

  const missingCanonical = [...canonicalIds].filter((id) => !seenIds.has(id));
  if (missingCanonical.length > 0) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      `Missing canonical LineageOS 24 surfaces from conformance matrix: ${missingCanonical.join(", ")}.`,
    );
  }

  const byLayer: Lineage24LayerConformanceSummary[] = bundle.profile.cuttlefishCompatSurfaces.map(
    (layerSpec) => {
      const layerEntries = entries.filter((e) => e.parentSurfaceId === layerSpec.surfaceId);
      return {
        layer: layerSpec.layer,
        parentSurfaceId: layerSpec.surfaceId,
        totalSurfaces: layerEntries.length,
        implementedInOracleOrQemu: layerEntries.filter(
          (e) => e.category === "implementedInOracleOrQemu",
        ).length,
        remainingPreHardwareEngineeringGap: layerEntries.filter(
          (e) => e.category === "remainingPreHardwareEngineeringGap",
        ).length,
        requiresPhysical7735hsOrThirdPartyReadback: layerEntries.filter(
          (e) => e.category === "requiresPhysical7735hsOrThirdPartyReadback",
        ).length,
        physicalScorePct: 0,
      };
    },
  );

  if (byLayer.length !== EXPECTED_CUTTLEFISH_LAYER_COUNT) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      `Expected ${EXPECTED_CUTTLEFISH_LAYER_COUNT} LineageOS 24 layers (L0-L9); got ${byLayer.length}.`,
    );
  }

  const sumByCategory =
    byCategory.implementedInOracleOrQemu.length +
    byCategory.remainingPreHardwareEngineeringGap.length +
    byCategory.requiresPhysical7735hsOrThirdPartyReadback.length;
  if (sumByCategory !== EXPECTED_LINEAGE24_SURFACE_COUNT) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      `Conformance matrix category counts must sum strictly to ${EXPECTED_LINEAGE24_SURFACE_COUNT}; got ${sumByCategory}.`,
    );
  }

  const headlessProtocolContractVerifiedCount = entries.filter(
    (e) => e.headlessProtocolContractVerified,
  ).length;
  const interactiveCuttlefishGuiVerifiedCount = entries.filter(
    (e) => e.interactiveCuttlefishGuiVerified,
  ).length;

  return {
    schema: "aiueos.lineage24-36surface-conformance-matrix.v1",
    otehonRepository: bundle.profile.otehonOracle.repository,
    lineageosVersion: bundle.profile.otehonOracle.lineageosVersion,
    androidVersion: bundle.profile.otehonOracle.androidVersion,
    manifestCommit: bundle.profile.otehonOracle.manifestCommit,
    totalSurfaceCount: entries.length,
    counts: {
      implementedInOracleOrQemu: byCategory.implementedInOracleOrQemu.length,
      remainingPreHardwareEngineeringGap: byCategory.remainingPreHardwareEngineeringGap.length,
      requiresPhysical7735hsOrThirdPartyReadback:
        byCategory.requiresPhysical7735hsOrThirdPartyReadback.length,
    },
    headlessProtocolContractVerifiedCount,
    interactiveCuttlefishGuiVerifiedCount,
    byCategory,
    byLayer,
    zeroScoreInflationConfirmed: true,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
    surfaces: entries,
  };
}

// ---------------------------------------------------------------------------
// Owner Physical 7735HS P5 Handoff Schema Builder
// ---------------------------------------------------------------------------

export function buildOwnerPhysicalHandoffSchema(
  bundle: LoadedProfileBundle,
): OwnerPhysicalHandoffSchema {
  const hw = bundle.hardware;
  return {
    schema: PHYSICAL_HANDOFF_SCHEMA,
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    handanTocScope: "codex:KOTOBA-1045",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    thirdPartyReadbackRequired: true,
    verifierMustDifferFromExecutor: true,
    antiConflationRules: {
      ruleId: "KOTOBA-296",
      qemuNeverCountsAsPhysical: true,
      cuttlefishNeverCountsAsPhysical: true,
      cryptoSimNeverCountsAsPhysical: true,
      protocolVerifierNeverCountsAsPhysical: true,
      headlessProtocolContractNeverCountsAsPhysical: true,
      headlessProtocolContractNeverCountsAsInteractiveGui: true,
      liveOvmfSecbootNeverCountsAsPhysical: true,
      liveZygoteArtOracleNeverCountsAsPhysical: true,
      liveCtsVtsOracleNeverCountsAsPhysical: true,
      unverifiedEqualsUnachieved: true,
      reject4KnLogicalSectors: true,
      rejectRetiredLinuxVm: true,
      noOtehonRuntimeFallback: true,
    },
    expectedPhysicalHardware: {
      deviceId: hw.deviceId,
      cpuModel: hw.cpu.modelName,
      cpuidVendor: hw.cpu.vendor,
      cpuidFamily: hw.cpu.cpuid.family,
      cpuidModel: hw.cpu.cpuid.model,
      cores: hw.cpu.cores,
      threads: hw.cpu.threads,
      hypervisorPresentMustBeFalse: true,
      smbiosUuid: hw.identity.smbiosUuid.trim().toUpperCase(),
      diskBytes: EXPECTED_DISK_BYTES,
      sectorFormat: "512e",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      reject4Kn: true,
      gptDiskGuid: hw.storage.gpt.diskGuid.trim().toUpperCase(),
      gptPartitionCount: 14,
      gpuDriver: hw.gpu.driver,
      yellowCarpBlobCount: 12,
      uefiSecureBootKeys: [...EXPECTED_SECURE_BOOT_KEYS],
      allowedPhysicalNicDrivers: [...EXPECTED_NIC_DRIVERS],
    },
    scorecardContract: {
      schema: bundle.profile.scorecardV1.schema,
      requiredRowCount: 55,
      requiredWeightSum: 100,
      requiredEvidenceLevels: ["device", "release"],
    },
    physicalReceiptRequiredTopLevelFields: [
      "schema",
      "evidenceLevel",
      "targetKind",
      "vmKind",
      "noAospRuntimeFallback",
      "runtimeFallbackToLineageOs",
      "noLinuxVmPremise",
      "hardware",
      "scorecard",
      "thirdPartyReadback",
    ],
    thirdPartyReadbackSchema: {
      requiredFields: [
        "executorId",
        "verifierId",
        "verified",
        "verifiedAt",
        "receiptDigestSha256",
      ],
      digestAlgorithm: "SHA-256(DAG-CBOR({ hardware, scorecard })) via computePhysicalEvidenceDigest",
      constraints: [
        "verified must be true",
        "verifierId.trim().toLowerCase() !== executorId.trim().toLowerCase()",
        "receiptDigestSha256 must match computePhysicalEvidenceDigest(hardware, scorecard) exactly",
        "zero secrets, private keys, or credential tokens permitted in receipt",
      ],
    },
    nonDestructivePreflightChecks: [
      {
        checkId: "preflight-00-cometq-inventory-rule8",
        description:
          "Run non-destructive Rule (1) & Rule (8) Comet Q (glkvm.local / 192.168.1.34) & Lab LAN inventory pre-flight (serialSha256, ABI=x86_64, imageSha256, stopConditions, rollbackPathVerified) via tools/probe-7735hs-cometq-inventory.mts with zero NVMe writes and zero OS flashing.",
        failClosedCondition:
          "Refuse physical flash (admissibleForPhysicalFlash=false, status='blocked-unverified-inventory') whenever serial, ABI, image hash, stop conditions, or rollback path cannot be deterministically verified.",
      },
      {
        checkId: "preflight-01-identity-cpuid",
        description:
          "Read SMBIOS UUID (E17C4588-8669-66FC-1CAF-0C47A9609D20) and CPUID (AuthenticAMD family 0x19 model 0x44, 8C/16T, hypervisorPresent=false).",
        failClosedCondition:
          "Refuse if hypervisorPresent=true, CPUID differs, or SMBIOS UUID mismatches.",
      },
      {
        checkId: "preflight-02-nvme-512e-gpt",
        description:
          "Inspect NVMe block geometry read-only: diskBytes=256,060,514,304 B, logicalSectorBytes=512 (512e), physicalSectorBytes=4096, and exact 14-partition A/B GPT (diskGuid DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D).",
        failClosedCondition:
          "Refuse any 4Kn (logicalSectorBytes=4096) disk or missing/altered GPT partition.",
      },
      {
        checkId: "preflight-03-uefi-secure-boot",
        description:
          "Confirm UEFI Secure Boot enabled with product key hierarchy PK-v1, KEK-v1, db-v1, db-v2 enrolled (read-only efi vars check).",
        failClosedCondition:
          "Refuse if Secure Boot disabled or any of PK-v1/KEK-v1/db-v1/db-v2 is missing.",
      },
      {
        checkId: "preflight-04-yellow-carp-gpu",
        description:
          "Confirm amdgpu loaded all 12 pinned amdgpu/yellow_carp_*.bin firmware blobs for Radeon 680M (Yellow Carp RDNA2).",
        failClosedCondition: "Refuse if any of the 12 Yellow Carp firmware blobs failed to load.",
      },
      {
        checkId: "preflight-05-nic-and-greencross",
        description:
          "Confirm physical Ethernet NIC driver in {r8169, e1000e, igc} and Green-Cross egress-off / ADR-0093 zero-secret posture before capturing evidence.",
        failClosedCondition:
          "Refuse unknown NIC driver or any private key/secret material in captured receipt.",
      },
      {
        checkId: "preflight-06-scorecard-and-third-party-readback",
        description:
          "Record all 55 ChromeOS-grade Scorecard v1 rows (weight sum 100) with per-row device/release evidence and obtain independent third-party readback (verifierId !== executorId).",
        failClosedCondition:
          "Refuse missing rows, weight sum != 100, self-attestation, or digest mismatch.",
      },
    ],
    physicalVerificationCommands: {
      verifyPhysicalReceipt:
        "node tools/p5-7735hs-accept.mts --mode physical-p5-verify --receipt <path-to-physical-7735hs-receipt.json> --out <path-to-verified-physical-p5-receipt.json>",
      verifyReadinessComposite:
        "node tools/run-7735hs-p5-readiness-suite.mts --verify docs/evidence/7735hs-p5-readiness-20261216.json",
      verifyManifest:
        "node tools/build-7735hs-p5-manifest.mts --dry-run",
      verifySecureBootEvidence:
        "node tools/verify-7735hs-secure-boot-avb.mts --verify docs/evidence/7735hs-secureboot-avb2-20261215.json",
      verifyGapClosureEvidence:
        "node tools/verify-lineageos24-gap-surfaces.mts --verify docs/evidence/7735hs-lineageos24-gap-closure-20261215.json",
      verifyUiShellContractsEvidence:
        "node tools/verify-lineageos24-ui-shell-contracts.mts --verify docs/evidence/7735hs-ui-shell-contracts-20261215.json",
      verifyCuttlefishGuiEvidence:
        "node tools/verify-cuttlefish-interactive-gui.mts --verify docs/evidence/7735hs-cuttlefish-gui-live-20261215.json",
      verifyLiveOvmfSecureBootEvidence:
        "node tools/verify-live-ovmf-secureboot.mts --verify docs/evidence/7735hs-live-ovmf-secureboot-20261215.json",
      verifyZygoteArtOracleEvidence:
        "node tools/verify-zygote-art-dex-oracle.mts --verify docs/evidence/7735hs-zygote-art-oracle-20261216.json",
      verifyCtsVtsOracleEvidence:
        "node tools/verify-cts-vts-differential-oracle.mts --verify docs/evidence/7735hs-cts-vts-oracle-20261216.json",
      verifyCometQInventoryPreflight:
        "node tools/probe-7735hs-cometq-inventory.mts --verify docs/evidence/7735hs-cometq-inventory-20261229.json",
    },
  };
}

// ---------------------------------------------------------------------------
// Composite Canonical Payload Helper & Suite Orchestrator (5 Sub-Gates)
// ---------------------------------------------------------------------------

export function buildReadinessCanonicalPayloadForCid(
  receipt: ReadinessSuitePayload | ReadinessSuiteOutput,
): ReadinessSuitePayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
    vmKind: receipt.vmKind,
    noAospRuntimeFallback: receipt.noAospRuntimeFallback,
    runtimeFallbackToLineageOs: receipt.runtimeFallbackToLineageOs,
    noLinuxVmPremise: receipt.noLinuxVmPremise,
    logicalSectorBytes: receipt.logicalSectorBytes,
    physicalSectorBytes: receipt.physicalSectorBytes,
    reject4Kn: receipt.reject4Kn,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    adrRefs: receipt.adrRefs,
    sourceBindings: receipt.sourceBindings,
    childReceipts: receipt.childReceipts,
    gates: receipt.gates,
    lineage24ConformanceMatrix: receipt.lineage24ConformanceMatrix,
    ownerPhysicalHandoff: receipt.ownerPhysicalHandoff,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export async function run7735hsP5ReadinessSuite(
  options: RunReadinessSuiteOptions = {},
): Promise<ReadinessSuiteOutput> {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode: "dry-run" | "seal" = options.dryRun ? "dry-run" : "seal";

  // Fail-closed top-level gate / anti-conflation / 512e / Android VM checks
  assertStrictPreHardwarePhysicalGate(
    {
      evidenceLevel: "pre-hardware-composite",
      physicalScorePct: options.requestedPhysicalScorePct ?? 0,
      strictHardwareVerified: options.strictHardwareVerifiedOverride ?? false,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: options.requiresOwnerPhysicalGateOverride ?? true,
    },
    "readiness-suite-options",
  );
  assertStrict512eSectorSize(
    options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES,
    "readiness-suite-options",
  );
  assertStrictAndroidVmKind(
    options.vmKindOverride ?? "awai-vm-android",
    true,
    "readiness-suite-options",
  );

  // Load and validate canonical distribution profile & hardware spec
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");
  assertStrict512eSectorSize(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");
  assertStrictAndroidVmKind(
    bundle.profile.otehonOracle.oracleVm.vmKind,
    bundle.profile.invariants.noLinuxVmPremise,
    "profile.json",
  );

  const detectQemuFn = options.detectQemuFn ?? detectHostQemuTooling;

  // -------------------------------------------------------------------------
  // Gate A: tools/build-7735hs-p5-manifest.mts
  // -------------------------------------------------------------------------
  const manifest = options.manifestOverride ?? build7735hsP5Manifest({ repoRoot });
  try {
    verify7735hsP5Manifest(manifest, { repoRoot });
  } catch (err) {
    const errCode = (err as { code?: string })?.code ?? "ERR_CHILD_RECEIPT_INVALID";
    const msg = err instanceof Error ? err.message : String(err);
    if (errCode === "ERR_MANIFEST_DIGEST_MISMATCH") {
      throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_CID_MISMATCH", `gateA_manifest: ${msg}`);
    }
    if (errCode === "ERR_PHYSICAL_GATE_VIOLATION") {
      throw new P5ReadinessSuiteError("ERR_PHYSICAL_GATE_VIOLATION", `gateA_manifest: ${msg}`);
    }
    throw new P5ReadinessSuiteError("ERR_CHILD_RECEIPT_INVALID", `gateA_manifest: ${msg}`);
  }

  if (
    manifest.payload.scorecardV1.rowCount !== EXPECTED_SCORECARD_ROW_COUNT ||
    manifest.payload.scorecardV1.weightSum !== EXPECTED_SCORECARD_WEIGHT_SUM ||
    manifest.payload.lineage24DifferentialSurfaces.surfaceCount !== EXPECTED_LINEAGE24_SURFACE_COUNT ||
    manifest.payload.gpuFirmwareInventory.yellowCarpBlobCount !== EXPECTED_YELLOW_CARP_BLOBS.length ||
    manifest.payload.storageGptGeometry.partitionCount !== EXPECTED_GPT_PARTITION_COUNT ||
    manifest.payload.storageGptGeometry.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES ||
    manifest.payload.storageGptGeometry.reject4Kn !== true
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      "gateA_manifest: canonical manifest counts (55 rows/100 weight, 36 surfaces, 12 Yellow Carp blobs, 14-part 512e GPT) mismatch.",
    );
  }

  // -------------------------------------------------------------------------
  // Gate B: tools/run-7735hs-live-qemu.mts --dry-run + committed live QEMU JSON
  // -------------------------------------------------------------------------
  const liveQemuDryRun =
    options.liveQemuDryRunOverride ??
    (await run7735hsLiveQemu(["--dry-run"], { repoRoot, detectQemuFn }));

  verifyLiveQemuChildReceipt(liveQemuDryRun, {
    context: "gateB_liveQemu.dryRun",
    expectedManifestCid: manifest.manifestCid,
    expectedProfileSha256: bundle.profileSha256,
    expectedHardwareSha256: bundle.hardwareSha256,
    requireLiveExecution: false,
  });

  const liveQemuEvidenceRel = options.liveQemuEvidencePath ?? DEFAULT_LIVE_QEMU_EVIDENCE_REL;
  const liveQemuEvidenceAbs = resolve(repoRoot, liveQemuEvidenceRel);
  const liveQemuCommittedRaw = readFileSync(liveQemuEvidenceAbs, "utf8");
  const liveQemuEvidenceSha256 = sha256Utf8(liveQemuCommittedRaw);
  const liveQemuCommitted =
    options.liveQemuCommittedOverride ??
    (JSON.parse(liveQemuCommittedRaw) as LiveQemuReceiptOutput);

  verifyLiveQemuChildReceipt(liveQemuCommitted, {
    context: "gateB_liveQemu.committed",
    expectedManifestCid: manifest.manifestCid,
    expectedProfileSha256: bundle.profileSha256,
    expectedHardwareSha256: bundle.hardwareSha256,
    requireLiveExecution: true,
  });

  // -------------------------------------------------------------------------
  // Gate C: tools/verify-7735hs-secure-boot-avb.mts --dry-run + committed JSON
  // -------------------------------------------------------------------------
  const secureBootDryRun =
    options.secureBootDryRunOverride ??
    run7735hsSecureBootAvbVerification({
      repoRoot,
      keyring: options.keyring,
      evidenceLevel: "crypto-sim",
    });

  verifySecureBootChildReceipt(secureBootDryRun, {
    repoRoot,
    context: "gateC_secureBootAvb2.dryRun",
    expectedManifestCid: manifest.manifestCid,
  });

  const secureBootEvidenceRel = options.secureBootEvidencePath ?? DEFAULT_SECURE_BOOT_EVIDENCE_REL;
  const secureBootEvidenceAbs = resolve(repoRoot, secureBootEvidenceRel);
  const secureBootCommittedRaw = readFileSync(secureBootEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(secureBootCommittedRaw);
  const secureBootEvidenceSha256 = sha256Utf8(secureBootCommittedRaw);
  const secureBootCommitted =
    options.secureBootCommittedOverride ??
    (JSON.parse(secureBootCommittedRaw) as SecureBootAvbReceiptOutput);

  verifySecureBootChildReceipt(secureBootCommitted, {
    repoRoot,
    context: "gateC_secureBootAvb2.committed",
    expectedManifestCid: manifest.manifestCid,
  });

  // -------------------------------------------------------------------------
  // Gate F: tools/verify-lineageos24-gap-surfaces.mts --dry-run + committed JSON
  // (executed before matrix classification so closed surfaces require live passing receipts)
  // -------------------------------------------------------------------------
  const gapClosureDryRun =
    options.gapClosureDryRunOverride ??
    runLineageos24GapSurfaceVerification({ repoRoot, dryRun: true });

  const verifiedGapDryRun = verifyGapClosureChildReceipt(gapClosureDryRun, {
    repoRoot,
    context: "gateF_lineage24GapSurfaceVerifiers.dryRun",
    expectedManifestCid: manifest.manifestCid,
  });

  const gapClosureEvidenceRel = options.gapClosureEvidencePath ?? DEFAULT_GAP_CLOSURE_EVIDENCE_REL;
  const gapClosureEvidenceAbs = resolve(repoRoot, gapClosureEvidenceRel);
  const gapClosureCommittedRaw = readFileSync(gapClosureEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(gapClosureCommittedRaw);
  const gapClosureEvidenceSha256 = sha256Utf8(gapClosureCommittedRaw);
  const gapClosureCommitted =
    options.gapClosureCommittedOverride ??
    (JSON.parse(gapClosureCommittedRaw) as Lineageos24GapClosureReceiptOutput);

  const verifiedGapCommitted = verifyGapClosureChildReceipt(gapClosureCommitted, {
    repoRoot,
    context: "gateF_lineage24GapSurfaceVerifiers.committed",
    expectedManifestCid: manifest.manifestCid,
  });

  const verifiedGapSurfaceIds = new Set<string>(
    [...verifiedGapDryRun.verifiedClosedSurfaceIds].filter((id) =>
      verifiedGapCommitted.verifiedClosedSurfaceIds.has(id),
    ),
  );

  // -------------------------------------------------------------------------
  // Gate G: tools/verify-lineageos24-ui-shell-contracts.mts --dry-run + committed JSON
  // (verifies headless protocol contracts for L7.2, L9.1, L9.4 without promoting them)
  // -------------------------------------------------------------------------
  const uiShellContractsDryRun =
    options.uiShellContractsDryRunOverride ??
    runLineageos24UiShellContractsVerification({ repoRoot, dryRun: true });

  const verifiedUiShellDryRun = verifyUiShellContractsChildReceipt(uiShellContractsDryRun, {
    repoRoot,
    context: "gateG_uiShellHeadlessContracts.dryRun",
    expectedManifestCid: manifest.manifestCid,
  });

  const uiShellContractsEvidenceRel =
    options.uiShellContractsEvidencePath ?? DEFAULT_UI_SHELL_CONTRACTS_EVIDENCE_REL;
  const uiShellContractsEvidenceAbs = resolve(repoRoot, uiShellContractsEvidenceRel);
  const uiShellContractsCommittedRaw = readFileSync(uiShellContractsEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(uiShellContractsCommittedRaw);
  const uiShellContractsEvidenceSha256 = sha256Utf8(uiShellContractsCommittedRaw);
  const uiShellContractsCommitted =
    options.uiShellContractsCommittedOverride ??
    (JSON.parse(uiShellContractsCommittedRaw) as UiShellContractsReceiptOutput);

  const verifiedUiShellCommitted = verifyUiShellContractsChildReceipt(uiShellContractsCommitted, {
    repoRoot,
    context: "gateG_uiShellHeadlessContracts.committed",
    expectedManifestCid: manifest.manifestCid,
  });

  const verifiedHeadlessUiShellSurfaceIds = new Set<string>(
    [...verifiedUiShellDryRun.verifiedHeadlessSurfaceIds].filter((id) =>
      verifiedUiShellCommitted.verifiedHeadlessSurfaceIds.has(id),
    ),
  );

  // -------------------------------------------------------------------------
  // Gate H: tools/verify-cuttlefish-interactive-gui.mts --mode dry-run + committed live JSON
  // (verifies live interactive Android 17 Awai OS Cuttlefish GUI for L7.2, L9.1, L9.4)
  // -------------------------------------------------------------------------
  const cuttlefishGuiDryRun =
    options.cuttlefishGuiDryRunOverride ??
    runCuttlefishInteractiveGuiVerification({ repoRoot, mode: "dry-run" });

  verifyCuttlefishGuiChildReceipt(cuttlefishGuiDryRun, {
    repoRoot,
    context: "gateH_cuttlefishInteractiveGui.dryRun",
    expectedManifestCid: manifest.manifestCid,
    requireLiveExecution: false,
  });

  const cuttlefishGuiEvidenceRel =
    options.cuttlefishGuiEvidencePath ?? DEFAULT_CUTTLEFISH_GUI_EVIDENCE_REL;
  const cuttlefishGuiEvidenceAbs = resolve(repoRoot, cuttlefishGuiEvidenceRel);
  const cuttlefishGuiCommittedRaw = readFileSync(cuttlefishGuiEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(cuttlefishGuiCommittedRaw);
  const cuttlefishGuiEvidenceSha256 = sha256Utf8(cuttlefishGuiCommittedRaw);
  const cuttlefishGuiCommitted =
    options.cuttlefishGuiCommittedOverride ??
    (JSON.parse(cuttlefishGuiCommittedRaw) as CuttlefishGuiReceiptOutput);

  const verifiedCuttlefishGuiCommitted = verifyCuttlefishGuiChildReceipt(cuttlefishGuiCommitted, {
    repoRoot,
    context: "gateH_cuttlefishInteractiveGui.committed",
    expectedManifestCid: manifest.manifestCid,
    requireLiveExecution: true,
  });

  // -------------------------------------------------------------------------
  // Gate I: tools/verify-live-ovmf-secureboot.mts --mode dry-run + committed live KVM JSON
  // (verifies live EDK2 OVMF UEFI Secure Boot positive + unsigned + tampered controls)
  // -------------------------------------------------------------------------
  const liveOvmfSecureBootDryRun =
    options.liveOvmfSecureBootDryRunOverride ??
    runLiveOvmfSecureBootVerification({ repoRoot, mode: "dry-run" });

  verifyLiveOvmfSecureBootChildReceipt(liveOvmfSecureBootDryRun, {
    repoRoot,
    context: "gateI_liveOvmfSecureBoot.dryRun",
    expectedManifestCid: manifest.manifestCid,
    requireLiveExecution: false,
  });

  const liveOvmfSecureBootEvidenceRel =
    options.liveOvmfSecureBootEvidencePath ?? DEFAULT_LIVE_OVMF_SECBOOT_EVIDENCE_REL;
  const liveOvmfSecureBootEvidenceAbs = resolve(repoRoot, liveOvmfSecureBootEvidenceRel);
  const liveOvmfSecureBootCommittedRaw = readFileSync(liveOvmfSecureBootEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(liveOvmfSecureBootCommittedRaw);
  const liveOvmfSecureBootEvidenceSha256 = sha256Utf8(liveOvmfSecureBootCommittedRaw);
  const liveOvmfSecureBootCommitted =
    options.liveOvmfSecureBootCommittedOverride ??
    (JSON.parse(liveOvmfSecureBootCommittedRaw) as LiveOvmfSecureBootReceiptOutput);

  const verifiedLiveOvmfSecbootCommitted = verifyLiveOvmfSecureBootChildReceipt(
    liveOvmfSecureBootCommitted,
    {
      repoRoot,
      context: "gateI_liveOvmfSecureBoot.committed",
      expectedManifestCid: manifest.manifestCid,
      requireLiveExecution: true,
    },
  );

  // -------------------------------------------------------------------------
  // Gate J: tools/verify-zygote-art-dex-oracle.mts --mode dry-run + committed live Cuttlefish JSON
  // (verifies live Android 17 Zygote64/system_server, dalvikvm64 DEX 035 parity, pm + APK v2/v3)
  // -------------------------------------------------------------------------
  const zygoteArtOracleDryRun =
    options.zygoteArtOracleDryRunOverride ??
    runZygoteArtDexOracleVerification({ repoRoot, mode: "dry-run" });

  verifyZygoteArtOracleChildReceipt(zygoteArtOracleDryRun, {
    repoRoot,
    context: "gateJ_zygoteArtDexOracle.dryRun",
    expectedManifestCid: manifest.manifestCid,
    requireLiveExecution: false,
  });

  const zygoteArtOracleEvidenceRel =
    options.zygoteArtOracleEvidencePath ?? DEFAULT_ZYGOTE_ART_ORACLE_EVIDENCE_REL;
  const zygoteArtOracleEvidenceAbs = resolve(repoRoot, zygoteArtOracleEvidenceRel);
  const zygoteArtOracleCommittedRaw = readFileSync(zygoteArtOracleEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(zygoteArtOracleCommittedRaw);
  const zygoteArtOracleEvidenceSha256 = sha256Utf8(zygoteArtOracleCommittedRaw);
  const zygoteArtOracleCommitted =
    options.zygoteArtOracleCommittedOverride ??
    (JSON.parse(zygoteArtOracleCommittedRaw) as ZygoteArtOracleReceiptOutput);

  const verifiedZygoteArtCommitted = verifyZygoteArtOracleChildReceipt(
    zygoteArtOracleCommitted,
    {
      repoRoot,
      context: "gateJ_zygoteArtDexOracle.committed",
      expectedManifestCid: manifest.manifestCid,
      requireLiveExecution: true,
    },
  );

  // -------------------------------------------------------------------------
  // Gate K: tools/verify-cts-vts-differential-oracle.mts --mode dry-run + committed live Cuttlefish JSON
  // (verifies live read-only Binder/SELinux/kotoba.grant, linker64/libc PT_TLS, Zygote/ART/APK, SF/WebView157/Green-Cross)
  // -------------------------------------------------------------------------
  const ctsVtsOracleDryRun =
    options.ctsVtsOracleDryRunOverride ??
    runCtsVtsDifferentialOracleVerification({ repoRoot, mode: "dry-run" });

  verifyCtsVtsOracleChildReceipt(ctsVtsOracleDryRun, {
    repoRoot,
    context: "gateK_ctsVtsDifferentialOracle.dryRun",
    expectedManifestCid: manifest.manifestCid,
    requireLiveExecution: false,
  });

  const ctsVtsOracleEvidenceRel =
    options.ctsVtsOracleEvidencePath ?? DEFAULT_CTS_VTS_ORACLE_EVIDENCE_REL;
  const ctsVtsOracleEvidenceAbs = resolve(repoRoot, ctsVtsOracleEvidenceRel);
  const ctsVtsOracleCommittedRaw = readFileSync(ctsVtsOracleEvidenceAbs, "utf8");
  assertNoSecretMaterialInReceipt(ctsVtsOracleCommittedRaw);
  const ctsVtsOracleEvidenceSha256 = sha256Utf8(ctsVtsOracleCommittedRaw);
  const ctsVtsOracleCommitted =
    options.ctsVtsOracleCommittedOverride ??
    (JSON.parse(ctsVtsOracleCommittedRaw) as CtsVtsOracleReceiptOutput);

  const verifiedCtsVtsCommitted = verifyCtsVtsOracleChildReceipt(
    ctsVtsOracleCommitted,
    {
      repoRoot,
      context: "gateK_ctsVtsDifferentialOracle.committed",
      expectedManifestCid: manifest.manifestCid,
      requireLiveExecution: true,
    },
  );

  // Gate K widened domains K5-K9: separate child receipt measured on a stock
  // Android 17 Cuttlefish reference (recorded image hash, unprivileged shell).
  const ctsVtsWidenedEvidenceRel =
    options.ctsVtsWidenedEvidencePath ?? DEFAULT_CTS_VTS_WIDENED_EVIDENCE_REL;
  const ctsVtsWidenedRaw = readFileSync(resolve(repoRoot, ctsVtsWidenedEvidenceRel), "utf8");
  assertNoSecretMaterialInReceipt(ctsVtsWidenedRaw);
  const ctsVtsWidenedCommitted =
    options.ctsVtsWidenedCommittedOverride ?? (JSON.parse(ctsVtsWidenedRaw) as CtsVtsWidenedReceipt);
  let verifiedCtsVtsWidened: ReturnType<typeof verifyCtsVtsWidenedReceipt>;
  try {
    verifiedCtsVtsWidened = verifyCtsVtsWidenedReceipt(ctsVtsWidenedCommitted, {
      repoRoot,
      requireLiveExecution: true,
    });
  } catch (err) {
    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError(
      code === "ERR_RECEIPT_CID_MISMATCH" ? "ERR_CHILD_RECEIPT_CID_MISMATCH" : "ERR_CHILD_RECEIPT_INVALID",
      `gateK_ctsVtsDifferentialOracle.widened: ${msg}`,
    );
  }
  if (ctsVtsWidenedCommitted.baselineGateKReceiptCid !== ctsVtsOracleCommitted.receiptCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "gateK_ctsVtsDifferentialOracle.widened: baselineGateKReceiptCid does not match the committed K1-K4 receipt.",
    );
  }
  // Gate K K4 re-run: per-network Green-Cross check on an isolated stock
  // reference plus the recorded 6520 replay that voids the baseline verdict.
  const ctsVtsK4RerunEvidenceRel =
    options.ctsVtsK4RerunEvidencePath ?? DEFAULT_CTS_VTS_K4_RERUN_EVIDENCE_REL;
  const ctsVtsK4RerunRaw = readFileSync(resolve(repoRoot, ctsVtsK4RerunEvidenceRel), "utf8");
  assertNoSecretMaterialInReceipt(ctsVtsK4RerunRaw);
  const ctsVtsK4RerunCommitted =
    options.ctsVtsK4RerunCommittedOverride ?? (JSON.parse(ctsVtsK4RerunRaw) as K4RerunReceipt);
  try {
    verifyK4GreenCrossRerunReceipt(ctsVtsK4RerunCommitted, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError(
      code === "ERR_RECEIPT_CID_MISMATCH" ? "ERR_CHILD_RECEIPT_CID_MISMATCH" : "ERR_CHILD_RECEIPT_INVALID",
      `gateK_ctsVtsDifferentialOracle.k4Rerun: ${msg}`,
    );
  }
  if (ctsVtsK4RerunCommitted.baselineGateKReceiptCid !== ctsVtsOracleCommitted.receiptCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "gateK_ctsVtsDifferentialOracle.k4Rerun: baselineGateKReceiptCid does not match the committed K1-K4 receipt.",
    );
  }
  if (verifiedCtsVtsCommitted.verifiedSurfaceIds.has("L4.3-green-cross-default-egress-off")) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      "gateK_ctsVtsDifferentialOracle: the main-table-only Green-Cross verdict must not back L4.3.",
    );
  }

  // Gate K AIUEOS-subject receipt: KERNEL_M3_7735HS.ELF booted on isolated gad KVM.
  const ctsVtsAiueosSubjectEvidenceRel =
    options.ctsVtsAiueosSubjectEvidencePath ?? DEFAULT_CTS_VTS_AIUEOS_SUBJECT_EVIDENCE_REL;
  const ctsVtsAiueosSubjectRaw = readFileSync(
    resolve(repoRoot, ctsVtsAiueosSubjectEvidenceRel),
    "utf8",
  );
  assertNoSecretMaterialInReceipt(ctsVtsAiueosSubjectRaw);
  const ctsVtsAiueosSubjectCommitted =
    options.ctsVtsAiueosSubjectCommittedOverride ??
    (JSON.parse(ctsVtsAiueosSubjectRaw) as AiueosSubjectReceipt);
  let verifiedAiueosSubject: ReturnType<typeof verifyAiueosSubjectReceipt>;
  try {
    verifiedAiueosSubject = verifyAiueosSubjectReceipt(ctsVtsAiueosSubjectCommitted, {
      repoRoot,
      requireLiveExecution: true,
    });
  } catch (err) {
    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError(
      code === "ERR_RECEIPT_CID_MISMATCH" ? "ERR_CHILD_RECEIPT_CID_MISMATCH" : "ERR_CHILD_RECEIPT_INVALID",
      `gateK_ctsVtsDifferentialOracle.aiueosSubject: ${msg}`,
    );
  }
  if (ctsVtsAiueosSubjectCommitted.baselineGateKReceiptCid !== ctsVtsOracleCommitted.receiptCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "gateK_ctsVtsDifferentialOracle.aiueosSubject: baselineGateKReceiptCid does not match the committed K1-K4 receipt.",
    );
  }

  // Gate K K10 Android 17 CDD platform baseline receipt (isolated 127.0.0.1:6521).
  const ctsVtsK10CddEvidenceRel =
    options.ctsVtsK10CddEvidencePath ?? DEFAULT_CTS_VTS_K10_CDD_EVIDENCE_REL;
  const ctsVtsK10CddRaw = readFileSync(resolve(repoRoot, ctsVtsK10CddEvidenceRel), "utf8");
  assertNoSecretMaterialInReceipt(ctsVtsK10CddRaw);
  const ctsVtsK10CddCommitted =
    options.ctsVtsK10CddCommittedOverride ??
    (JSON.parse(ctsVtsK10CddRaw) as K10CddReceipt);
  let verifiedK10Cdd: ReturnType<typeof verifyK10CddReceipt>;
  try {
    verifiedK10Cdd = verifyK10CddReceipt(ctsVtsK10CddCommitted, {
      repoRoot,
      requireLiveExecution: true,
    });
  } catch (err) {
    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError(
      code === "ERR_RECEIPT_CID_MISMATCH" ? "ERR_CHILD_RECEIPT_CID_MISMATCH" : "ERR_CHILD_RECEIPT_INVALID",
      `gateK_ctsVtsDifferentialOracle.k10Cdd: ${msg}`,
    );
  }
  if (ctsVtsK10CddCommitted.baselineGateKReceiptCid !== ctsVtsOracleCommitted.receiptCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "gateK_ctsVtsDifferentialOracle.k10Cdd: baselineGateKReceiptCid does not match the committed K1-K4 receipt.",
    );
  }

  // Gate K K11 Framework/LineageOS 24 & L9 Awai/Manimani parity receipt (isolated 127.0.0.1:6521).
  const ctsVtsK11FrameworkMeijiEvidenceRel =
    options.ctsVtsK11FrameworkMeijiEvidencePath ?? DEFAULT_CTS_VTS_K11_FRAMEWORK_MEIJI_EVIDENCE_REL;
  const ctsVtsK11FrameworkMeijiRaw = readFileSync(
    resolve(repoRoot, ctsVtsK11FrameworkMeijiEvidenceRel),
    "utf8",
  );
  assertNoSecretMaterialInReceipt(ctsVtsK11FrameworkMeijiRaw);
  const ctsVtsK11FrameworkMeijiCommitted =
    options.ctsVtsK11FrameworkMeijiCommittedOverride ??
    (JSON.parse(ctsVtsK11FrameworkMeijiRaw) as K11FrameworkMeijiReceipt);
  let verifiedK11FrameworkMeiji: ReturnType<typeof verifyK11FrameworkMeijiReceipt>;
  try {
    verifiedK11FrameworkMeiji = verifyK11FrameworkMeijiReceipt(ctsVtsK11FrameworkMeijiCommitted, {
      repoRoot,
      requireLiveExecution: true,
    });
  } catch (err) {
    const code = (err as { code?: string })?.code;
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError(
      code === "ERR_RECEIPT_CID_MISMATCH" ? "ERR_CHILD_RECEIPT_CID_MISMATCH" : "ERR_CHILD_RECEIPT_INVALID",
      `gateK_ctsVtsDifferentialOracle.k11FrameworkMeiji: ${msg}`,
    );
  }
  if (ctsVtsK11FrameworkMeijiCommitted.baselineGateKReceiptCid !== ctsVtsOracleCommitted.receiptCid) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "gateK_ctsVtsDifferentialOracle.k11FrameworkMeiji: baselineGateKReceiptCid does not match the committed K1-K4 receipt.",
    );
  }

  const k4RerunProvesGreenCross =
    ctsVtsK4RerunCommitted.runs.length === 2 &&
    ["as-booted", "egress-off-control"].every((id) => {
      const run = ctsVtsK4RerunCommitted.runs.find((r) => r.runId === id);
      return (
        run !== undefined &&
        run.status === "pass" &&
        ["k4-green-cross-main-table", "k4-green-cross-all-tables", "k4-green-cross-connectivity-per-network"].every(
          (cid) => run.checks.find((c) => c.checkId === cid)?.result === "pass",
        )
      );
    });

  const gateKVerifiedSurfaceIds = new Set<string>([
    ...verifiedCtsVtsCommitted.verifiedSurfaceIds,
    ...verifiedCtsVtsWidened.verifiedLineage24SurfaceIds,
    ...(k4RerunProvesGreenCross ? ["L4.3-green-cross-default-egress-off"] : []),
  ]);

  // -------------------------------------------------------------------------
  // Gate D: tools/aosp-oracle-harness.mts + 36-Surface Conformance Matrix
  // -------------------------------------------------------------------------
  const aospOracle =
    options.aospOracleOverride ?? runOracleHarness(["--mode", "validate-only"], { repoRoot });

  verifyAospOracleChildReceipt(aospOracle, "gateD_aospOracle");

  const lineage24ConformanceMatrix = buildAndValidateLineage24ConformanceMatrix(
    bundle,
    options.surfacesOverride ?? manifest.payload.lineage24DifferentialSurfaces.surfaces,
    aospOracle.payload.goldenVectors.families,
    options.surfaceClassificationsOverride ?? CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
    verifiedGapSurfaceIds,
    verifiedHeadlessUiShellSurfaceIds,
    verifiedCuttlefishGuiCommitted.verifiedInteractiveGuiSurfaceIds,
    verifiedLiveOvmfSecbootCommitted.liveTrialsPassedCount === 3,
    verifiedZygoteArtCommitted.verifiedSurfaceIds,
    gateKVerifiedSurfaceIds,
  );

  // -------------------------------------------------------------------------
  // Gate E: tools/p5-7735hs-accept.mts --mode qemu-mimic + Owner Handoff Schema
  // -------------------------------------------------------------------------
  const p5AcceptQemuMimic =
    options.p5AcceptQemuMimicOverride ??
    runP5AcceptHarness(["--mode", "qemu-mimic", "--dry-run"], { repoRoot, detectQemuFn });

  verifyP5AcceptChildReceipt(p5AcceptQemuMimic, "qemu-mimic", "gateE_p5Accept.qemuMimic");

  const p5AcceptCuttlefishDiff =
    options.p5AcceptCuttlefishDiffOverride ??
    runP5AcceptHarness(["--mode", "cuttlefish-diff", "--dry-run"], { repoRoot });

  verifyP5AcceptChildReceipt(
    p5AcceptCuttlefishDiff,
    "cuttlefish-diff",
    "gateE_p5Accept.cuttlefishDiff",
  );

  const ownerPhysicalHandoff = buildOwnerPhysicalHandoffSchema(bundle);

  // -------------------------------------------------------------------------
  // Assemble & Seal Composite DAG-CBOR CIDv1 Readiness Receipt
  // -------------------------------------------------------------------------
  const childReceipts: ReadinessSuitePayload["childReceipts"] = {
    manifest: {
      gate: "A",
      role: "p5-ram-live-manifest",
      toolOrArtifact: "tools/build-7735hs-p5-manifest.mts",
      receiptCid: manifest.manifestCid,
      receiptCidType: manifest.manifestCidType,
      dagCborSha256: manifest.dagCborSha256,
      dagCborByteLength: manifest.dagCborByteLength,
      evidenceLevel: "design",
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    liveQemuDryRun: {
      gate: "B",
      role: "live-qemu-ovmf-dry-run",
      toolOrArtifact: "tools/run-7735hs-live-qemu.mts --dry-run",
      receiptCid: liveQemuDryRun.receiptCid,
      receiptCidType: liveQemuDryRun.receiptCidType,
      dagCborSha256: liveQemuDryRun.dagCborSha256,
      dagCborByteLength: liveQemuDryRun.dagCborByteLength,
      evidenceLevel: liveQemuDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    liveQemuCommitted: {
      gate: "B",
      role: "live-qemu-ovmf-committed-evidence",
      toolOrArtifact: liveQemuEvidenceRel,
      receiptCid: liveQemuCommitted.receiptCid,
      receiptCidType: liveQemuCommitted.receiptCidType,
      dagCborSha256: liveQemuCommitted.dagCborSha256,
      dagCborByteLength: liveQemuCommitted.dagCborByteLength,
      evidenceLevel: liveQemuCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    secureBootAvbDryRun: {
      gate: "C",
      role: "secureboot-avb2-dry-run",
      toolOrArtifact: "tools/verify-7735hs-secure-boot-avb.mts --dry-run",
      receiptCid: secureBootDryRun.receiptCid,
      receiptCidType: secureBootDryRun.receiptCidType,
      dagCborSha256: secureBootDryRun.dagCborSha256,
      dagCborByteLength: secureBootDryRun.dagCborByteLength,
      evidenceLevel: secureBootDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    secureBootAvbCommitted: {
      gate: "C",
      role: "secureboot-avb2-committed-evidence",
      toolOrArtifact: secureBootEvidenceRel,
      receiptCid: secureBootCommitted.receiptCid,
      receiptCidType: secureBootCommitted.receiptCidType,
      dagCborSha256: secureBootCommitted.dagCborSha256,
      dagCborByteLength: secureBootCommitted.dagCborByteLength,
      evidenceLevel: secureBootCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    aospOracle: {
      gate: "D",
      role: "aosp-compat-golden-differential-oracle",
      toolOrArtifact: "tools/aosp-oracle-harness.mts --mode validate-only",
      receiptCid: aospOracle.receiptCid,
      receiptCidType: aospOracle.receiptCidType,
      dagCborSha256: aospOracle.dagCborSha256,
      dagCborByteLength: aospOracle.dagCborByteLength,
      evidenceLevel: "cuttlefish-oracle",
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    p5AcceptQemuMimic: {
      gate: "E",
      role: "p5-accept-qemu-mimic",
      toolOrArtifact: "tools/p5-7735hs-accept.mts --mode qemu-mimic --dry-run",
      receiptCid: p5AcceptQemuMimic.receiptCid,
      receiptCidType: p5AcceptQemuMimic.receiptCidType,
      dagCborSha256: p5AcceptQemuMimic.dagCborSha256,
      dagCborByteLength: p5AcceptQemuMimic.dagCborByteLength,
      evidenceLevel: p5AcceptQemuMimic.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    p5AcceptCuttlefishDiff: {
      gate: "E",
      role: "p5-accept-cuttlefish-diff-baseline",
      toolOrArtifact: "tools/p5-7735hs-accept.mts --mode cuttlefish-diff --dry-run",
      receiptCid: p5AcceptCuttlefishDiff.receiptCid,
      receiptCidType: p5AcceptCuttlefishDiff.receiptCidType,
      dagCborSha256: p5AcceptCuttlefishDiff.dagCborSha256,
      dagCborByteLength: p5AcceptCuttlefishDiff.dagCborByteLength,
      evidenceLevel: p5AcceptCuttlefishDiff.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    lineage24GapClosureDryRun: {
      gate: "F",
      role: "lineageos24-gap-surface-verifiers-dry-run",
      toolOrArtifact: "tools/verify-lineageos24-gap-surfaces.mts --dry-run",
      receiptCid: gapClosureDryRun.receiptCid,
      receiptCidType: gapClosureDryRun.receiptCidType,
      dagCborSha256: gapClosureDryRun.dagCborSha256,
      dagCborByteLength: gapClosureDryRun.dagCborByteLength,
      evidenceLevel: gapClosureDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    lineage24GapClosureCommitted: {
      gate: "F",
      role: "lineageos24-gap-surface-verifiers-committed-evidence",
      toolOrArtifact: gapClosureEvidenceRel,
      receiptCid: gapClosureCommitted.receiptCid,
      receiptCidType: gapClosureCommitted.receiptCidType,
      dagCborSha256: gapClosureCommitted.dagCborSha256,
      dagCborByteLength: gapClosureCommitted.dagCborByteLength,
      evidenceLevel: gapClosureCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    uiShellContractsDryRun: {
      gate: "G",
      role: "ui-shell-webview-headless-contracts-dry-run",
      toolOrArtifact: "tools/verify-lineageos24-ui-shell-contracts.mts --dry-run",
      receiptCid: uiShellContractsDryRun.receiptCid,
      receiptCidType: uiShellContractsDryRun.receiptCidType,
      dagCborSha256: uiShellContractsDryRun.dagCborSha256,
      dagCborByteLength: uiShellContractsDryRun.dagCborByteLength,
      evidenceLevel: uiShellContractsDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    uiShellContractsCommitted: {
      gate: "G",
      role: "ui-shell-webview-headless-contracts-committed-evidence",
      toolOrArtifact: uiShellContractsEvidenceRel,
      receiptCid: uiShellContractsCommitted.receiptCid,
      receiptCidType: uiShellContractsCommitted.receiptCidType,
      dagCborSha256: uiShellContractsCommitted.dagCborSha256,
      dagCborByteLength: uiShellContractsCommitted.dagCborByteLength,
      evidenceLevel: uiShellContractsCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    cuttlefishGuiDryRun: {
      gate: "H",
      role: "cuttlefish-interactive-gui-dry-run",
      toolOrArtifact: "tools/verify-cuttlefish-interactive-gui.mts --mode dry-run",
      receiptCid: cuttlefishGuiDryRun.receiptCid,
      receiptCidType: cuttlefishGuiDryRun.receiptCidType,
      dagCborSha256: cuttlefishGuiDryRun.dagCborSha256,
      dagCborByteLength: cuttlefishGuiDryRun.dagCborByteLength,
      evidenceLevel: cuttlefishGuiDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    cuttlefishGuiCommitted: {
      gate: "H",
      role: "cuttlefish-interactive-gui-committed-live-evidence",
      toolOrArtifact: cuttlefishGuiEvidenceRel,
      receiptCid: cuttlefishGuiCommitted.receiptCid,
      receiptCidType: cuttlefishGuiCommitted.receiptCidType,
      dagCborSha256: cuttlefishGuiCommitted.dagCborSha256,
      dagCborByteLength: cuttlefishGuiCommitted.dagCborByteLength,
      evidenceLevel: cuttlefishGuiCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    liveOvmfSecureBootDryRun: {
      gate: "I",
      role: "live-ovmf-secureboot-dry-run",
      toolOrArtifact: "tools/verify-live-ovmf-secureboot.mts --mode dry-run",
      receiptCid: liveOvmfSecureBootDryRun.receiptCid,
      receiptCidType: liveOvmfSecureBootDryRun.receiptCidType,
      dagCborSha256: liveOvmfSecureBootDryRun.dagCborSha256,
      dagCborByteLength: liveOvmfSecureBootDryRun.dagCborByteLength,
      evidenceLevel: liveOvmfSecureBootDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    liveOvmfSecureBootCommitted: {
      gate: "I",
      role: "live-ovmf-secureboot-committed-live-kvm-evidence",
      toolOrArtifact: liveOvmfSecureBootEvidenceRel,
      receiptCid: liveOvmfSecureBootCommitted.receiptCid,
      receiptCidType: liveOvmfSecureBootCommitted.receiptCidType,
      dagCborSha256: liveOvmfSecureBootCommitted.dagCborSha256,
      dagCborByteLength: liveOvmfSecureBootCommitted.dagCborByteLength,
      evidenceLevel: liveOvmfSecureBootCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    zygoteArtOracleDryRun: {
      gate: "J",
      role: "zygote-art-dex-oracle-dry-run",
      toolOrArtifact: "tools/verify-zygote-art-dex-oracle.mts --mode dry-run",
      receiptCid: zygoteArtOracleDryRun.receiptCid,
      receiptCidType: zygoteArtOracleDryRun.receiptCidType,
      dagCborSha256: zygoteArtOracleDryRun.dagCborSha256,
      dagCborByteLength: zygoteArtOracleDryRun.dagCborByteLength,
      evidenceLevel: zygoteArtOracleDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    zygoteArtOracleCommitted: {
      gate: "J",
      role: "zygote-art-dex-oracle-committed-live-cuttlefish-evidence",
      toolOrArtifact: zygoteArtOracleEvidenceRel,
      receiptCid: zygoteArtOracleCommitted.receiptCid,
      receiptCidType: zygoteArtOracleCommitted.receiptCidType,
      dagCborSha256: zygoteArtOracleCommitted.dagCborSha256,
      dagCborByteLength: zygoteArtOracleCommitted.dagCborByteLength,
      evidenceLevel: zygoteArtOracleCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsOracleDryRun: {
      gate: "K",
      role: "cts-vts-differential-oracle-dry-run",
      toolOrArtifact: "tools/verify-cts-vts-differential-oracle.mts --mode dry-run",
      receiptCid: ctsVtsOracleDryRun.receiptCid,
      receiptCidType: ctsVtsOracleDryRun.receiptCidType,
      dagCborSha256: ctsVtsOracleDryRun.dagCborSha256,
      dagCborByteLength: ctsVtsOracleDryRun.dagCborByteLength,
      evidenceLevel: ctsVtsOracleDryRun.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsOracleCommitted: {
      gate: "K",
      role: "cts-vts-differential-oracle-committed-live-cuttlefish-evidence",
      toolOrArtifact: ctsVtsOracleEvidenceRel,
      receiptCid: ctsVtsOracleCommitted.receiptCid,
      receiptCidType: ctsVtsOracleCommitted.receiptCidType,
      dagCborSha256: ctsVtsOracleCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsOracleCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsOracleCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsWidenedCommitted: {
      gate: "K",
      role: "cts-vts-widened-domains-committed-stock-cuttlefish-evidence",
      toolOrArtifact: ctsVtsWidenedEvidenceRel,
      receiptCid: ctsVtsWidenedCommitted.receiptCid,
      receiptCidType: ctsVtsWidenedCommitted.receiptCidType,
      dagCborSha256: ctsVtsWidenedCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsWidenedCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsWidenedCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsK4RerunCommitted: {
      gate: "K",
      role: "cts-vts-k4-green-cross-rerun-committed-isolated-cuttlefish-evidence",
      toolOrArtifact: ctsVtsK4RerunEvidenceRel,
      receiptCid: ctsVtsK4RerunCommitted.receiptCid,
      receiptCidType: ctsVtsK4RerunCommitted.receiptCidType,
      dagCborSha256: ctsVtsK4RerunCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsK4RerunCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsK4RerunCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsAiueosSubjectCommitted: {
      gate: "K",
      role: "cts-vts-aiueos-subject-committed-live-kvm-evidence",
      toolOrArtifact: ctsVtsAiueosSubjectEvidenceRel,
      receiptCid: ctsVtsAiueosSubjectCommitted.receiptCid,
      receiptCidType: ctsVtsAiueosSubjectCommitted.receiptCidType,
      dagCborSha256: ctsVtsAiueosSubjectCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsAiueosSubjectCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsAiueosSubjectCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsK10CddCommitted: {
      gate: "K",
      role: "cts-vts-k10-cdd-committed-isolated-cuttlefish-evidence",
      toolOrArtifact: ctsVtsK10CddEvidenceRel,
      receiptCid: ctsVtsK10CddCommitted.receiptCid,
      receiptCidType: ctsVtsK10CddCommitted.receiptCidType,
      dagCborSha256: ctsVtsK10CddCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsK10CddCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsK10CddCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    ctsVtsK11FrameworkMeijiCommitted: {
      gate: "K",
      role: "cts-vts-k11-framework-meiji-committed-isolated-cuttlefish-evidence",
      toolOrArtifact: ctsVtsK11FrameworkMeijiEvidenceRel,
      receiptCid: ctsVtsK11FrameworkMeijiCommitted.receiptCid,
      receiptCidType: ctsVtsK11FrameworkMeijiCommitted.receiptCidType,
      dagCborSha256: ctsVtsK11FrameworkMeijiCommitted.dagCborSha256,
      dagCborByteLength: ctsVtsK11FrameworkMeijiCommitted.dagCborByteLength,
      evidenceLevel: ctsVtsK11FrameworkMeijiCommitted.evidenceLevel,
      cidVerified: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
  };

  const payload: ReadinessSuitePayload = {
    schema: READINESS_RECEIPT_SCHEMA,
    cidType: READINESS_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "pre-hardware-composite",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    logicalSectorBytes: 512,
    physicalSectorBytes: 4096,
    reject4Kn: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: [
      "KOTOBA-1050",
      "KOTOBA-1045",
      "KOTOBA-1036",
      "KOTOBA-1051",
      "KOTOBA-1052",
      "KOTOBA-296",
    ],
    adrRefs: ["ADR-0026-D18", "ADR-0011", "ADR-2608130100", "ADR-0093"],
    sourceBindings: {
      profilePath: bundle.profilePath,
      profileSha256: bundle.profileSha256,
      hardwarePath: bundle.hardwarePath,
      hardwareSha256: bundle.hardwareSha256,
      liveQemuEvidencePath: liveQemuEvidenceRel,
      liveQemuEvidenceSha256,
      secureBootEvidencePath: secureBootEvidenceRel,
      secureBootEvidenceSha256,
      gapClosureEvidencePath: gapClosureEvidenceRel,
      gapClosureEvidenceSha256,
      uiShellContractsEvidencePath: uiShellContractsEvidenceRel,
      uiShellContractsEvidenceSha256,
      cuttlefishGuiEvidencePath: cuttlefishGuiEvidenceRel,
      cuttlefishGuiEvidenceSha256,
      liveOvmfSecureBootEvidencePath: liveOvmfSecureBootEvidenceRel,
      liveOvmfSecureBootEvidenceSha256,
      zygoteArtOracleEvidencePath: zygoteArtOracleEvidenceRel,
      zygoteArtOracleEvidenceSha256,
      ctsVtsOracleEvidencePath: ctsVtsOracleEvidenceRel,
      ctsVtsOracleEvidenceSha256,
      ctsVtsWidenedEvidencePath: ctsVtsWidenedEvidenceRel,
      ctsVtsWidenedEvidenceSha256: sha256Utf8(ctsVtsWidenedRaw),
      ctsVtsK4RerunEvidencePath: ctsVtsK4RerunEvidenceRel,
      ctsVtsK4RerunEvidenceSha256: sha256Utf8(ctsVtsK4RerunRaw),
      ctsVtsAiueosSubjectEvidencePath: ctsVtsAiueosSubjectEvidenceRel,
      ctsVtsAiueosSubjectEvidenceSha256: sha256Utf8(ctsVtsAiueosSubjectRaw),
      ctsVtsK10CddEvidencePath: ctsVtsK10CddEvidenceRel,
      ctsVtsK10CddEvidenceSha256: sha256Utf8(ctsVtsK10CddRaw),
      ctsVtsK11FrameworkMeijiEvidencePath: ctsVtsK11FrameworkMeijiEvidenceRel,
      ctsVtsK11FrameworkMeijiEvidenceSha256: sha256Utf8(ctsVtsK11FrameworkMeijiRaw),
    },
    childReceipts,
    gates: {
      gateA_manifest: {
        passed: true,
        manifestCid: manifest.manifestCid,
        scorecardRowCount: manifest.payload.scorecardV1.rowCount,
        scorecardWeightSum: manifest.payload.scorecardV1.weightSum,
        lineage24SurfaceCount: manifest.payload.lineage24DifferentialSurfaces.surfaceCount,
        yellowCarpBlobCount: manifest.payload.gpuFirmwareInventory.yellowCarpBlobCount,
        gptPartitionCount: manifest.payload.storageGptGeometry.partitionCount,
        logicalSectorBytes: 512,
        reject4Kn: true,
        uefiSecureBootKeys: [...manifest.payload.uefiSecureBootPolicy.keyHierarchy],
        physicalScorePct: 0,
        requiresOwnerPhysicalGate: true,
      },
      gateB_liveQemu: {
        passed: true,
        dryRunReceiptCid: liveQemuDryRun.receiptCid,
        committedReceiptCid: liveQemuCommitted.receiptCid,
        committedMode: "live",
        committedStatus: liveQemuCommitted.liveExecution.status,
        evidenceLevel: "qemu",
        nvmeDiskBytes: liveQemuCommitted.nvme512eGpt.diskBytes,
        nvmeLogicalSectorBytes: 512,
        nvmePartitionCount: 14,
        qmpPciAllRequiredDevicesPresent: true,
        qmpBlockOvmfAndNvmeVerified: true,
        ovmfBdsObserved: true,
        nvmeBootEntryObserved: true,
        dryRunNegativeSelfChecksPassed: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateC_secureBootAvb2: {
        passed: true,
        dryRunReceiptCid: secureBootDryRun.receiptCid,
        committedReceiptCid: secureBootCommitted.receiptCid,
        evidenceLevel: "crypto-sim",
        uefiSecureBootKeyHierarchy: [...secureBootCommitted.uefiSecureBoot.keyHierarchy],
        avbAbFinalActiveSlot: secureBootCommitted.avb2AndAbFailover.abStateMachine.finalActiveSlot,
        avbAbFailoverCount: secureBootCommitted.avb2AndAbFailover.abStateMachine.failoverCount,
        greenCrossEgress: "off",
        credentialCardPrivateKeyExportable: false,
        zeroPrivateKeyMaterialConfirmed: true,
        totalChecksPassed: secureBootCommitted.summary.totalChecksPassed,
        totalChecks: secureBootCommitted.summary.totalChecks,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateD_aospOracleAndLineage24Matrix: {
        passed: true,
        oracleReceiptCid: aospOracle.receiptCid,
        oracleMode: "validate-only",
        goldenVectorFamilyCount: aospOracle.payload.goldenVectors.familyCount,
        goldenVectorCaseCount: aospOracle.payload.goldenVectors.caseCount,
        goldenVectorPassedCaseCount: aospOracle.payload.goldenVectors.passedCaseCount,
        goldenVectorFamilyIds: aospOracle.payload.goldenVectors.families.map((f) => f.familyId),
        lineage24SurfaceCount: lineage24ConformanceMatrix.totalSurfaceCount,
        implementedInOracleOrQemuCount:
          lineage24ConformanceMatrix.counts.implementedInOracleOrQemu,
        remainingPreHardwareEngineeringGapCount:
          lineage24ConformanceMatrix.counts.remainingPreHardwareEngineeringGap,
        requiresPhysical7735hsOrThirdPartyReadbackCount:
          lineage24ConformanceMatrix.counts.requiresPhysical7735hsOrThirdPartyReadback,
        headlessProtocolContractVerifiedCount:
          lineage24ConformanceMatrix.headlessProtocolContractVerifiedCount,
        interactiveCuttlefishGuiVerifiedCount:
          lineage24ConformanceMatrix.interactiveCuttlefishGuiVerifiedCount,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateE_p5AcceptAndPhysicalHandoff: {
        passed: true,
        qemuMimicReceiptCid: p5AcceptQemuMimic.receiptCid,
        cuttlefishDiffReceiptCid: p5AcceptCuttlefishDiff.receiptCid,
        qemuMimicEvidenceLevel: "qemu",
        cuttlefishDiffEvidenceLevel: "cuttlefish-oracle",
        handoffSchema: PHYSICAL_HANDOFF_SCHEMA,
        thirdPartyReadbackRequired: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateF_lineage24GapSurfaceVerifiers: {
        passed: true,
        dryRunReceiptCid: gapClosureDryRun.receiptCid,
        committedReceiptCid: gapClosureCommitted.receiptCid,
        evidenceLevel: "protocol-verifier",
        closedGapSurfaceCount: gapClosureCommitted.summary.closedGapSurfaceCount,
        remainingPreHardwareGapCount: gapClosureCommitted.summary.remainingPreHardwareGapCount,
        preservedPhysicalOnlyCount: gapClosureCommitted.summary.preservedPhysicalOnlyCount,
        closedSurfaceIds: [...gapClosureCommitted.closedSurfaceIds],
        totalPositiveChecks: gapClosureCommitted.summary.totalPositiveChecks,
        totalNegativeChecks: gapClosureCommitted.summary.totalNegativeChecks,
        totalChecksPassed: gapClosureCommitted.summary.totalChecksPassed,
        totalChecks: gapClosureCommitted.summary.totalChecks,
        zeroPrivateKeyMaterialConfirmed: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateG_uiShellHeadlessContracts: {
        passed: true,
        dryRunReceiptCid: uiShellContractsDryRun.receiptCid,
        committedReceiptCid: uiShellContractsCommitted.receiptCid,
        evidenceLevel: "headless-protocol-contract",
        verifiedHeadlessSurfaceIds: [...uiShellContractsCommitted.verifiedHeadlessSurfaceIds],
        headlessProtocolContractVerifiedCount:
          uiShellContractsCommitted.summary.headlessProtocolContractVerifiedCount,
        interactiveCuttlefishGuiVerifiedCount: 0,
        promotesToImplementedInOracleOrQemu: false,
        totalPositiveChecks: uiShellContractsCommitted.summary.totalPositiveChecks,
        totalNegativeChecks: uiShellContractsCommitted.summary.totalNegativeChecks,
        totalChecksPassed: uiShellContractsCommitted.summary.totalChecksPassed,
        totalChecks: uiShellContractsCommitted.summary.totalChecks,
        zeroPrivateKeyMaterialConfirmed: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateH_cuttlefishInteractiveGui: {
        passed: true,
        dryRunReceiptCid: cuttlefishGuiDryRun.receiptCid,
        committedReceiptCid: cuttlefishGuiCommitted.receiptCid,
        committedMode: "live-gad-cuttlefish",
        committedStatus: "live-cuttlefish-gui-verified",
        evidenceLevel: "cuttlefish",
        targetSerial: cuttlefishGuiCommitted.liveExecution.targetIdentity!.serial,
        targetProductDevice: cuttlefishGuiCommitted.liveExecution.targetIdentity!.productDevice,
        targetBuildRelease: cuttlefishGuiCommitted.liveExecution.targetIdentity!.buildRelease,
        verifiedInteractiveGuiSurfaceIds: [...cuttlefishGuiCommitted.liveExecution.verifiedSurfaceIds],
        interactiveCuttlefishGuiVerifiedCount:
          cuttlefishGuiCommitted.interactiveCuttlefishGuiVerifiedCount,
        displayBounds: `${cuttlefishGuiCommitted.liveExecution.l72SurfaceFlinger!.displayWidth}x${cuttlefishGuiCommitted.liveExecution.l72SurfaceFlinger!.displayHeight}`,
        webViewVersionName:
          cuttlefishGuiCommitted.liveExecution.l94WebView157!.webViewVersionName,
        screencapPngSha256:
          cuttlefishGuiCommitted.liveExecution.l72SurfaceFlinger!.screencap.pngSha256,
        negativeSelfCheckCount: cuttlefishGuiCommitted.negativeSelfChecks.count,
        zeroRawPngCommitted: true,
        zeroPrivateKeyMaterialConfirmed: true,
        forbiddenTokensAbsent: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateI_liveOvmfSecureBoot: {
        passed: true,
        dryRunReceiptCid: liveOvmfSecureBootDryRun.receiptCid,
        committedReceiptCid: liveOvmfSecureBootCommitted.receiptCid,
        committedMode: "live-gad-kvm",
        committedStatus: "live-ovmf-secboot-3of3-verified",
        evidenceLevel: "qemu",
        keyCustodyPosture: "ZERO_PRIVATE_KEYS",
        qemuMachine: "q35,smm=on",
        liveTrialsPassedCount: 3,
        positiveSignedExecuted: true,
        negativeUnsignedRefused: true,
        negativeTamperedRefused: true,
        unsignedEfiSha256:
          liveOvmfSecureBootCommitted.liveExecution.trials!.negativeUnsigned.binarySha256,
        signedEfiSha256:
          liveOvmfSecureBootCommitted.liveExecution.trials!.positiveSigned.binarySha256,
        tamperedEfiSha256:
          liveOvmfSecureBootCommitted.liveExecution.trials!.negativeTampered1Byte.binarySha256,
        negativeSelfCheckCount: liveOvmfSecureBootCommitted.negativeSelfChecks.count,
        zeroPrivateKeyMaterialConfirmed: true,
        forbiddenTokensAbsent: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateJ_zygoteArtDexOracle: {
        passed: true,
        dryRunReceiptCid: zygoteArtOracleDryRun.receiptCid,
        committedReceiptCid: zygoteArtOracleCommitted.receiptCid,
        committedMode: "live-gad-cuttlefish",
        committedStatus: "live-cuttlefish-zygote-art-dex-verified",
        evidenceLevel: "cuttlefish",
        targetSerial: zygoteArtOracleCommitted.liveExecution.targetIdentity!.serial,
        targetProductDevice: zygoteArtOracleCommitted.liveExecution.targetIdentity!.productDevice,
        targetBuildRelease: zygoteArtOracleCommitted.liveExecution.targetIdentity!.buildRelease,
        zygote64Pid: zygoteArtOracleCommitted.liveExecution.j1ZygoteTopology!.zygote64Pid,
        systemServerPid: zygoteArtOracleCommitted.liveExecution.j1ZygoteTopology!.systemServerPid,
        appProcess64ElfMachine:
          zygoteArtOracleCommitted.liveExecution.j1ZygoteTopology!.appProcess64ElfMachine,
        aospDexVmOpcodeCount: 16,
        dalvikVmPositiveParityCount:
          zygoteArtOracleCommitted.summary.dalvikVmPositiveParityCount,
        dalvikVmNegativeRefusedCount:
          zygoteArtOracleCommitted.summary.dalvikVmNegativeRefusedCount,
        remoteTmpCleanupVerified: true,
        liveApkPath:
          zygoteArtOracleCommitted.liveExecution.j3PmAndApkSigning!.liveSystemApk.apkPath,
        liveApkHasV2AndV3Schemes: true,
        verifiedSurfaceIds: [...zygoteArtOracleCommitted.liveExecution.verifiedSurfaceIds],
        negativeSelfCheckCount: zygoteArtOracleCommitted.negativeSelfChecks.count,
        zeroPrivateKeyMaterialConfirmed: true,
        forbiddenTokensAbsent: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
      gateK_ctsVtsDifferentialOracle: {
        passed: true,
        dryRunReceiptCid: ctsVtsOracleDryRun.receiptCid,
        committedReceiptCid: ctsVtsOracleCommitted.receiptCid,
        committedMode: "live-gad-cuttlefish",
        committedStatus: "live-cuttlefish-cts-vts-subset-verified",
        evidenceLevel: "cuttlefish",
        targetSerial: ctsVtsOracleCommitted.liveExecution.targetIdentity!.serial,
        targetProductDevice: ctsVtsOracleCommitted.liveExecution.targetIdentity!.productDevice,
        targetBuildRelease: ctsVtsOracleCommitted.liveExecution.targetIdentity!.buildRelease,
        binderServiceCount: ctsVtsOracleCommitted.summary.binderServiceCount,
        selinuxMode: "Enforcing",
        linker64ElfMachine:
          ctsVtsOracleCommitted.liveExecution.k2BionicLinkerPtTls!.linker64.elfMachine,
        libcPtTlsPresent: true,
        linkerDefaultNamespaceIsolated: true,
        dalvikvmVersionOutput:
          ctsVtsOracleCommitted.liveExecution.k3ZygoteArtApk!.dalvikvmVersionOutput,
        liveApkHasV2AndV3Schemes: true,
        webViewVersionName:
          ctsVtsOracleCommitted.liveExecution.k4SurfaceFlingerWebViewGreenCross!.webViewVersionName,
        greenCrossBaselineCounted: false,
        greenCrossRouteSources: [...ctsVtsK4RerunCommitted.greenCrossRouteSources],
        subsetDomainCount: 4,
        passedDomainCount: 3,
        baselineK4Status: "fail",
        k4RerunReceiptCid: ctsVtsK4RerunCommitted.receiptCid,
        k4RerunReferenceBuildId: ctsVtsK4RerunCommitted.referenceImage!.buildId,
        k4RerunReferenceSerial: ctsVtsK4RerunCommitted.targetIdentity!.serial,
        k4RerunRuns: ctsVtsK4RerunCommitted.runs.map((r) => ({
          runId: r.runId,
          status: r.status,
          pass: r.counts.pass,
          fail: r.counts.fail,
          notRun: r.counts.notRun,
        })),
        k4RecordedReplay: {
          serial: ctsVtsK4RerunCommitted.recordedReplay.serial,
          status: ctsVtsK4RerunCommitted.recordedReplay.status,
          pass: ctsVtsK4RerunCommitted.recordedReplay.counts.pass,
          fail: ctsVtsK4RerunCommitted.recordedReplay.counts.fail,
          notRun: ctsVtsK4RerunCommitted.recordedReplay.counts.notRun,
        },
        widenedReceiptCid: ctsVtsWidenedCommitted.receiptCid,
        widenedReferenceBuildId: ctsVtsWidenedCommitted.referenceImage!.buildId,
        widenedReferenceSerial: ctsVtsWidenedCommitted.targetIdentity!.serial,
        widenedDomainCount: 5,
        widenedPassedDomainCount: ctsVtsWidenedCommitted.widenedDomains.passedDomainCount,
        widenedFailedDomainCount: ctsVtsWidenedCommitted.widenedDomains.failedDomainCount,
        widenedNotRunDomainCount: ctsVtsWidenedCommitted.widenedDomains.notRunDomainCount,
        widenedCheckCounts: { ...ctsVtsWidenedCommitted.widenedDomains.checkCounts },
        widenedPerDomain: ctsVtsWidenedCommitted.widenedDomains.domains.map((d) => ({
          domainId: d.domainId,
          status: d.status,
          pass: d.counts.pass,
          fail: d.counts.fail,
          notRun: d.counts.notRun,
          remainingGapBp: d.remainingGapBp,
        })),
        widenedVerifiedSurfaceIds: [...verifiedCtsVtsWidened.verifiedLineage24SurfaceIds],
        aiueosSubjectReceiptCid: ctsVtsAiueosSubjectCommitted.receiptCid,
        aiueosSubjectKotobaCommit: ctsVtsAiueosSubjectCommitted.kernelBoot!.kotobaRepoCommit,
        aiueosSubjectKernelSha256: ctsVtsAiueosSubjectCommitted.kernelBoot!.kernelSha256,
        aiueosSubjectCheckCounts: { ...verifiedAiueosSubject.checkCounts },
        aiueosSubjectKernelLayerCheckCounts: {
          ...(verifiedAiueosSubject.kernelLayerCheckCounts ?? { pass: 0, fail: 0, notRun: 0 }),
        },
        k10CddReceiptCid: ctsVtsK10CddCommitted.receiptCid,
        k10CddReferenceBuildId: ctsVtsK10CddCommitted.referenceImage!.buildId,
        k10CddReferenceSerial: ctsVtsK10CddCommitted.targetIdentity!.serial,
        k10CddStatus: verifiedK10Cdd.status,
        k10CddCheckCounts: { ...verifiedK10Cdd.counts },
        k11FrameworkMeijiReceiptCid: ctsVtsK11FrameworkMeijiCommitted.receiptCid,
        k11FrameworkMeijiReferenceBuildId: ctsVtsK11FrameworkMeijiCommitted.referenceImage!.buildId,
        k11FrameworkMeijiReferenceSerial: ctsVtsK11FrameworkMeijiCommitted.targetIdentity!.serial,
        k11FrameworkMeijiStatus: verifiedK11FrameworkMeiji.status,
        k11FrameworkMeijiCheckCounts: { ...verifiedK11FrameworkMeiji.counts },
        verifiedSurfaceIds: [...gateKVerifiedSurfaceIds].sort(),
        negativeSelfCheckCount: ctsVtsOracleCommitted.negativeSelfChecks.count,
        nonDestructiveReadOnly: true,
        zeroPrivateKeyMaterialConfirmed: true,
        forbiddenTokensAbsent: true,
        physicalScorePct: 0,
        strictHardwareVerified: false,
        requiresOwnerPhysicalGate: true,
      },
    },
    lineage24ConformanceMatrix,
    ownerPhysicalHandoff,
    summary: {
      allElevenGatesPassed: true,
      gateCount: 11,
      verifiedChildReceiptCount: 25,
      scorecardRowCount: 55,
      scorecardWeightSum: 100,
      lineage24SurfaceCount: 36,
      implementedInOracleOrQemuCount:
        lineage24ConformanceMatrix.counts.implementedInOracleOrQemu,
      remainingPreHardwareEngineeringGapCount:
        lineage24ConformanceMatrix.counts.remainingPreHardwareEngineeringGap,
      requiresPhysical7735hsOrThirdPartyReadbackCount:
        lineage24ConformanceMatrix.counts.requiresPhysical7735hsOrThirdPartyReadback,
      yellowCarpBlobCount: 12,
      gptPartitionCount: 14,
      goldenVectorFamilyCount: 6,
      goldenVectorCaseCount: aospOracle.payload.goldenVectors.caseCount,
      gapVerifierClosedSurfaceCount: gapClosureCommitted.summary.closedGapSurfaceCount,
      gapVerifierCheckCount: gapClosureCommitted.summary.totalChecks,
      headlessProtocolContractVerifiedCount:
        lineage24ConformanceMatrix.headlessProtocolContractVerifiedCount,
      interactiveCuttlefishGuiVerifiedCount:
        lineage24ConformanceMatrix.interactiveCuttlefishGuiVerifiedCount,
      uiShellContractCheckCount: uiShellContractsCommitted.summary.totalChecks,
      liveOvmfSecureBootTrialsPassedCount: 3,
      liveZygoteArtPositiveParityCount:
        zygoteArtOracleCommitted.summary.dalvikVmPositiveParityCount,
      liveZygoteArtNegativeRefusedCount:
        zygoteArtOracleCommitted.summary.dalvikVmNegativeRefusedCount,
      liveCtsVtsSubsetDomainsPassedCount: 3,
      liveCtsVtsVerifiedSurfaceCount: gateKVerifiedSurfaceIds.size,
      zeroPrivateKeyMaterialConfirmed: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note: "Composite pre-hardware P5 readiness receipt orchestrating all 11 7735HS x LineageOS 24 sub-gates (Gates A-K, 25 verified child receipts: manifest, live QEMU/OVMF, Secure Boot + AVB 2.0 + Green-Cross, AOSP golden differential oracle + 36-surface conformance matrix, P5 accept + physical handoff schema, Gate F gap-surface verifiers, Gate G headless UI/Shell/WebView protocol contracts, Gate H live Android 17 Awai OS Cuttlefish interactive GUI 3/3 closing L7.2/L9.1/L9.4, Gate I live gad KVM EDK2 OVMF UEFI Secure Boot positive + unsigned + 1-byte tampered negative proof, Gate J live gad Cuttlefish Android 17 Zygote64/ART dalvikvm64/DEX 035/APK v2+v3 differential oracle, and Gate K live read-only gad Cuttlefish CTS/VTS subset differential oracle: baseline K1-K4 3/4 domains (baseline 2026-12-16 6520 K4 Green-Cross stays voided), isolated Awai OS / LineageOS 24 K4 re-run (127.0.0.1:6521, vsoc_x86_64, WebView 157.0.8103.78, as-booted 8/0/0 + egress-off-control 8/0/0 backing L4.3), widened domains K5-K9 (33 pass / 0 fail / 5 not-run including both LineageOS K7 checks), AIUEOS-subject v2 (KERNEL_M3_7735HS.ELF from kotoba a6116ec6b on isolated gad KVM: 2/0/58 CTS/VTS + 8/0/0 separated kernel-layer sub-checks with countedAsCtsVts=false), K10 Android 17 CDD platform baseline on isolated Awai OS RC147 Cuttlefish 127.0.0.1:6521 (9 pass / 0 fail / 1 not-run; StrongBox/Keymaster stays not-run behind KOTOBA-296), and K11 Framework/LineageOS 24 and L9 Awai/Manimani parity on isolated Awai OS RC147 Cuttlefish 127.0.0.1:6521 (honest fail/pass breakdown with zero raw screenshots committed and absent Meiji L9 packages and Awai FS/WNFS mounts never faked)). 36-surface breakdown stays strictly honest at 31 implementedInOracleOrQemu / 0 remainingPreHardwareEngineeringGap / 5 requiresPhysical7735hsOrThirdPartyReadback with interactiveCuttlefishGuiVerifiedCount=3. Strictly pre-hardware: physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296 / KOTOBA-1036 / KOTOBA-1050 / KOTOBA-1051 / KOTOBA-1052 / ADR-0011 / ADR-0093).",
  };

  assertStrictPreHardwarePhysicalGate(payload, "composite-readiness-payload");

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const output: ReadinessSuiteOutput = {
    receiptCid: cid,
    receiptCidType: READINESS_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertNoSecretMaterialInReceipt(output);
  return output;
}

// ---------------------------------------------------------------------------
// Composite Receipt Verifier (Fail-Closed Post-Seal & Cross-Binding Check)
// ---------------------------------------------------------------------------

export function verify7735hsP5ReadinessReceipt(
  receipt: ReadinessSuiteOutput,
  options: { repoRoot?: string } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== READINESS_RECEIPT_SCHEMA) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected composite readiness receipt schema '${READINESS_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  // 1. ADR-0093 zero-secret scan
  try {
    assertNoSecretMaterialInReceipt(receipt);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", msg);
  }

  // 2. KOTOBA-296 anti-conflation & physical gate checks
  assertStrictPreHardwarePhysicalGate(receipt, "composite-receipt");
  assertStrictPreHardwarePhysicalGate(
    {
      evidenceLevel: receipt.evidenceLevel,
      physicalScorePct: receipt.summary?.physicalScorePct,
      strictHardwareVerified: receipt.summary?.strictHardwareVerified,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: receipt.summary?.requiresOwnerPhysicalGate,
    },
    "composite-receipt.summary",
  );
  assertStrictPreHardwarePhysicalGate(
    {
      evidenceLevel: receipt.evidenceLevel,
      physicalScorePct: receipt.ownerPhysicalHandoff?.physicalScorePct,
      strictHardwareVerified: receipt.ownerPhysicalHandoff?.strictHardwareVerified,
      physicalAcceptanceClaimed: receipt.ownerPhysicalHandoff?.physicalAcceptanceClaimed,
      requiresOwnerPhysicalGate: receipt.ownerPhysicalHandoff?.requiresOwnerPhysicalGate,
    },
    "composite-receipt.ownerPhysicalHandoff",
  );

  // 3. 512e logical sector, Android VM-only, and non-fallback invariants
  assertStrict512eSectorSize(receipt.logicalSectorBytes, "composite-receipt");
  if (receipt.reject4Kn !== true || receipt.physicalSectorBytes !== EXPECTED_PHYSICAL_SECTOR_BYTES) {
    throw new P5ReadinessSuiteError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Composite readiness receipt must enforce reject4Kn=true and 512e geometry.",
    );
  }
  assertStrictAndroidVmKind(receipt.vmKind, receipt.noLinuxVmPremise, "composite-receipt");
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new P5ReadinessSuiteError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Composite readiness receipt violates Otehon non-fallback invariant.",
    );
  }

  // 4. Recompute composite DAG-CBOR CIDv1 to detect any post-seal tamper
  const canonicalPayload = buildReadinessCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonicalPayload as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Composite readiness receipt DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  // 5. Cross-check all child receipt CIDs and repo bindings
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const canonicalManifest = build7735hsP5Manifest({ repoRoot });
  const canonicalOracle = runOracleHarness(["--mode", "validate-only"], { repoRoot });
  const canonicalCuttlefishDiff = runP5AcceptHarness(["--mode", "cuttlefish-diff", "--dry-run"], {
    repoRoot,
  });

  if (
    receipt.sourceBindings.profileSha256 !== bundle.profileSha256 ||
    receipt.sourceBindings.hardwareSha256 !== bundle.hardwareSha256
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_BINDING_MISMATCH",
      "Composite receipt profileSha256 or hardwareSha256 does not match canonical repo files.",
    );
  }

  const cr = receipt.childReceipts;
  const allChildEntries: Array<[string, ChildReceiptRecord]> = [
    ["manifest", cr.manifest],
    ["liveQemuDryRun", cr.liveQemuDryRun],
    ["liveQemuCommitted", cr.liveQemuCommitted],
    ["secureBootAvbDryRun", cr.secureBootAvbDryRun],
    ["secureBootAvbCommitted", cr.secureBootAvbCommitted],
    ["aospOracle", cr.aospOracle],
    ["p5AcceptQemuMimic", cr.p5AcceptQemuMimic],
    ["p5AcceptCuttlefishDiff", cr.p5AcceptCuttlefishDiff],
    ["lineage24GapClosureDryRun", cr.lineage24GapClosureDryRun],
    ["lineage24GapClosureCommitted", cr.lineage24GapClosureCommitted],
    ["uiShellContractsDryRun", cr.uiShellContractsDryRun],
    ["uiShellContractsCommitted", cr.uiShellContractsCommitted],
    ["cuttlefishGuiDryRun", cr.cuttlefishGuiDryRun],
    ["cuttlefishGuiCommitted", cr.cuttlefishGuiCommitted],
    ["liveOvmfSecureBootDryRun", cr.liveOvmfSecureBootDryRun],
    ["liveOvmfSecureBootCommitted", cr.liveOvmfSecureBootCommitted],
    ["zygoteArtOracleDryRun", cr.zygoteArtOracleDryRun],
    ["zygoteArtOracleCommitted", cr.zygoteArtOracleCommitted],
    ["ctsVtsOracleDryRun", cr.ctsVtsOracleDryRun],
    ["ctsVtsOracleCommitted", cr.ctsVtsOracleCommitted],
    ["ctsVtsWidenedCommitted", cr.ctsVtsWidenedCommitted],
    ["ctsVtsK4RerunCommitted", cr.ctsVtsK4RerunCommitted],
    ["ctsVtsAiueosSubjectCommitted", cr.ctsVtsAiueosSubjectCommitted],
    ["ctsVtsK10CddCommitted", cr.ctsVtsK10CddCommitted],
    ["ctsVtsK11FrameworkMeijiCommitted", cr.ctsVtsK11FrameworkMeijiCommitted],
  ];
  for (const [name, child] of allChildEntries) {
    assertValidCidV1Format(child?.receiptCid, `childReceipts.${name}`);
    assertStrictPreHardwarePhysicalGate(
      {
        evidenceLevel: child.evidenceLevel,
        physicalScorePct: child.physicalScorePct,
        strictHardwareVerified: child.strictHardwareVerified,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: child.requiresOwnerPhysicalGate,
      },
      `childReceipts.${name}`,
    );
    if (child.cidVerified !== true) {
      throw new P5ReadinessSuiteError(
        "ERR_CHILD_RECEIPT_CID_MISMATCH",
        `childReceipts.${name} is not marked cidVerified=true.`,
      );
    }
  }

  // Deterministic child CID cross-checks
  if (
    cr.manifest.receiptCid !== canonicalManifest.manifestCid ||
    receipt.gates.gateA_manifest.manifestCid !== canonicalManifest.manifestCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Manifest child CID mismatch: receipt=${cr.manifest.receiptCid}, canonical=${canonicalManifest.manifestCid}.`,
    );
  }
  if (
    cr.aospOracle.receiptCid !== canonicalOracle.receiptCid ||
    receipt.gates.gateD_aospOracleAndLineage24Matrix.oracleReceiptCid !== canonicalOracle.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `AOSP oracle child CID mismatch: receipt=${cr.aospOracle.receiptCid}, canonical=${canonicalOracle.receiptCid}.`,
    );
  }
  if (
    cr.p5AcceptCuttlefishDiff.receiptCid !== canonicalCuttlefishDiff.receiptCid ||
    receipt.gates.gateE_p5AcceptAndPhysicalHandoff.cuttlefishDiffReceiptCid !==
      canonicalCuttlefishDiff.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `p5-accept cuttlefish-diff child CID mismatch: receipt=${cr.p5AcceptCuttlefishDiff.receiptCid}, canonical=${canonicalCuttlefishDiff.receiptCid}.`,
    );
  }

  // Committed evidence child CID cross-checks on disk
  const liveQemuRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.liveQemuEvidencePath),
    "utf8",
  );
  const liveQemuParsed = JSON.parse(liveQemuRaw) as LiveQemuReceiptOutput;
  verifyLiveQemuChildReceipt(liveQemuParsed, {
    context: "verify.liveQemuCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
    expectedProfileSha256: bundle.profileSha256,
    expectedHardwareSha256: bundle.hardwareSha256,
    requireLiveExecution: true,
  });
  if (
    cr.liveQemuCommitted.receiptCid !== liveQemuParsed.receiptCid ||
    receipt.sourceBindings.liveQemuEvidenceSha256 !== sha256Utf8(liveQemuRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Live QEMU evidence CID/SHA mismatch: receipt=${cr.liveQemuCommitted.receiptCid}, disk=${liveQemuParsed.receiptCid}.`,
    );
  }

  const secureBootRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.secureBootEvidencePath),
    "utf8",
  );
  const secureBootParsed = JSON.parse(secureBootRaw) as SecureBootAvbReceiptOutput;
  verifySecureBootChildReceipt(secureBootParsed, {
    repoRoot,
    context: "verify.secureBootCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
  });
  if (
    cr.secureBootAvbCommitted.receiptCid !== secureBootParsed.receiptCid ||
    receipt.sourceBindings.secureBootEvidenceSha256 !== sha256Utf8(secureBootRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Secure Boot/AVB2 evidence CID/SHA mismatch: receipt=${cr.secureBootAvbCommitted.receiptCid}, disk=${secureBootParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate F dry-run + committed gap-closure evidence CID cross-checks
  const canonicalGapDryRun = runLineageos24GapSurfaceVerification({ repoRoot, dryRun: true });
  if (
    cr.lineage24GapClosureDryRun.receiptCid !== canonicalGapDryRun.receiptCid ||
    receipt.gates.gateF_lineage24GapSurfaceVerifiers.dryRunReceiptCid !== canonicalGapDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate F gap-closure dry-run CID mismatch: receipt=${cr.lineage24GapClosureDryRun.receiptCid}, canonical=${canonicalGapDryRun.receiptCid}.`,
    );
  }
  const gapClosureRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.gapClosureEvidencePath),
    "utf8",
  );
  const gapClosureParsed = JSON.parse(gapClosureRaw) as Lineageos24GapClosureReceiptOutput;
  verifyGapClosureChildReceipt(gapClosureParsed, {
    repoRoot,
    context: "verify.gapClosureCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
  });
  if (
    cr.lineage24GapClosureCommitted.receiptCid !== gapClosureParsed.receiptCid ||
    receipt.sourceBindings.gapClosureEvidenceSha256 !== sha256Utf8(gapClosureRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate F gap-closure evidence CID/SHA mismatch: receipt=${cr.lineage24GapClosureCommitted.receiptCid}, disk=${gapClosureParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate G dry-run + committed UI/Shell/WebView headless contracts CID cross-checks
  const canonicalUiShellDryRun = runLineageos24UiShellContractsVerification({
    repoRoot,
    dryRun: true,
  });
  if (
    cr.uiShellContractsDryRun.receiptCid !== canonicalUiShellDryRun.receiptCid ||
    receipt.gates.gateG_uiShellHeadlessContracts.dryRunReceiptCid !==
      canonicalUiShellDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate G UI/Shell contracts dry-run CID mismatch: receipt=${cr.uiShellContractsDryRun.receiptCid}, canonical=${canonicalUiShellDryRun.receiptCid}.`,
    );
  }
  const uiShellRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.uiShellContractsEvidencePath),
    "utf8",
  );
  const uiShellParsed = JSON.parse(uiShellRaw) as UiShellContractsReceiptOutput;
  verifyUiShellContractsChildReceipt(uiShellParsed, {
    repoRoot,
    context: "verify.uiShellContractsCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
  });
  if (
    cr.uiShellContractsCommitted.receiptCid !== uiShellParsed.receiptCid ||
    receipt.sourceBindings.uiShellContractsEvidenceSha256 !== sha256Utf8(uiShellRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate G UI/Shell contracts evidence CID/SHA mismatch: receipt=${cr.uiShellContractsCommitted.receiptCid}, disk=${uiShellParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate H dry-run + committed live Cuttlefish GUI CID cross-checks
  const canonicalCuttlefishGuiDryRun = runCuttlefishInteractiveGuiVerification({
    repoRoot,
    mode: "dry-run",
  });
  if (
    cr.cuttlefishGuiDryRun.receiptCid !== canonicalCuttlefishGuiDryRun.receiptCid ||
    receipt.gates.gateH_cuttlefishInteractiveGui.dryRunReceiptCid !==
      canonicalCuttlefishGuiDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate H Cuttlefish GUI dry-run CID mismatch: receipt=${cr.cuttlefishGuiDryRun.receiptCid}, canonical=${canonicalCuttlefishGuiDryRun.receiptCid}.`,
    );
  }
  const cuttlefishGuiRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.cuttlefishGuiEvidencePath),
    "utf8",
  );
  const cuttlefishGuiParsed = JSON.parse(cuttlefishGuiRaw) as CuttlefishGuiReceiptOutput;
  verifyCuttlefishGuiChildReceipt(cuttlefishGuiParsed, {
    repoRoot,
    context: "verify.cuttlefishGuiCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
    requireLiveExecution: true,
  });
  if (
    cr.cuttlefishGuiCommitted.receiptCid !== cuttlefishGuiParsed.receiptCid ||
    receipt.sourceBindings.cuttlefishGuiEvidenceSha256 !== sha256Utf8(cuttlefishGuiRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate H Cuttlefish GUI evidence CID/SHA mismatch: receipt=${cr.cuttlefishGuiCommitted.receiptCid}, disk=${cuttlefishGuiParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate I dry-run + committed live OVMF Secure Boot CID cross-checks
  const canonicalLiveOvmfDryRun = runLiveOvmfSecureBootVerification({
    repoRoot,
    mode: "dry-run",
  });
  if (
    cr.liveOvmfSecureBootDryRun.receiptCid !== canonicalLiveOvmfDryRun.receiptCid ||
    receipt.gates.gateI_liveOvmfSecureBoot.dryRunReceiptCid !== canonicalLiveOvmfDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate I live OVMF Secure Boot dry-run CID mismatch: receipt=${cr.liveOvmfSecureBootDryRun.receiptCid}, canonical=${canonicalLiveOvmfDryRun.receiptCid}.`,
    );
  }
  const liveOvmfRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.liveOvmfSecureBootEvidencePath),
    "utf8",
  );
  const liveOvmfParsed = JSON.parse(liveOvmfRaw) as LiveOvmfSecureBootReceiptOutput;
  verifyLiveOvmfSecureBootChildReceipt(liveOvmfParsed, {
    repoRoot,
    context: "verify.liveOvmfSecureBootCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
    requireLiveExecution: true,
  });
  if (
    cr.liveOvmfSecureBootCommitted.receiptCid !== liveOvmfParsed.receiptCid ||
    receipt.sourceBindings.liveOvmfSecureBootEvidenceSha256 !== sha256Utf8(liveOvmfRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate I live OVMF Secure Boot evidence CID/SHA mismatch: receipt=${cr.liveOvmfSecureBootCommitted.receiptCid}, disk=${liveOvmfParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate J dry-run + committed live Cuttlefish Zygote/ART/DEX/APK CID cross-checks
  const canonicalZygoteArtDryRun = runZygoteArtDexOracleVerification({
    repoRoot,
    mode: "dry-run",
  });
  if (
    cr.zygoteArtOracleDryRun.receiptCid !== canonicalZygoteArtDryRun.receiptCid ||
    receipt.gates.gateJ_zygoteArtDexOracle.dryRunReceiptCid !== canonicalZygoteArtDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate J Zygote/ART oracle dry-run CID mismatch: receipt=${cr.zygoteArtOracleDryRun.receiptCid}, canonical=${canonicalZygoteArtDryRun.receiptCid}.`,
    );
  }
  const zygoteArtRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.zygoteArtOracleEvidencePath),
    "utf8",
  );
  const zygoteArtParsed = JSON.parse(zygoteArtRaw) as ZygoteArtOracleReceiptOutput;
  verifyZygoteArtOracleChildReceipt(zygoteArtParsed, {
    repoRoot,
    context: "verify.zygoteArtOracleCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
    requireLiveExecution: true,
  });
  if (
    cr.zygoteArtOracleCommitted.receiptCid !== zygoteArtParsed.receiptCid ||
    receipt.sourceBindings.zygoteArtOracleEvidenceSha256 !== sha256Utf8(zygoteArtRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate J Zygote/ART oracle evidence CID/SHA mismatch: receipt=${cr.zygoteArtOracleCommitted.receiptCid}, disk=${zygoteArtParsed.receiptCid}.`,
    );
  }

  // Deterministic Gate K dry-run + committed live Cuttlefish CTS/VTS oracle CID cross-checks
  const canonicalCtsVtsDryRun = runCtsVtsDifferentialOracleVerification({
    repoRoot,
    mode: "dry-run",
  });
  if (
    cr.ctsVtsOracleDryRun.receiptCid !== canonicalCtsVtsDryRun.receiptCid ||
    receipt.gates.gateK_ctsVtsDifferentialOracle.dryRunReceiptCid !==
      canonicalCtsVtsDryRun.receiptCid
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Gate K CTS/VTS oracle dry-run CID mismatch: receipt=${cr.ctsVtsOracleDryRun.receiptCid}, canonical=${canonicalCtsVtsDryRun.receiptCid}.`,
    );
  }
  const ctsVtsRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsOracleEvidencePath),
    "utf8",
  );
  const ctsVtsParsed = JSON.parse(ctsVtsRaw) as CtsVtsOracleReceiptOutput;
  verifyCtsVtsOracleChildReceipt(ctsVtsParsed, {
    repoRoot,
    context: "verify.ctsVtsOracleCommitted",
    expectedManifestCid: canonicalManifest.manifestCid,
    requireLiveExecution: true,
  });
  if (
    cr.ctsVtsOracleCommitted.receiptCid !== ctsVtsParsed.receiptCid ||
    receipt.sourceBindings.ctsVtsOracleEvidenceSha256 !== sha256Utf8(ctsVtsRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K CTS/VTS oracle evidence CID/SHA mismatch: receipt=${cr.ctsVtsOracleCommitted.receiptCid}, disk=${ctsVtsParsed.receiptCid}.`,
    );
  }
  const widenedRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsWidenedEvidencePath),
    "utf8",
  );
  const widenedParsed = JSON.parse(widenedRaw) as CtsVtsWidenedReceipt;
  try {
    verifyCtsVtsWidenedReceipt(widenedParsed, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `verify.ctsVtsWidenedCommitted: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    cr.ctsVtsWidenedCommitted?.receiptCid !== widenedParsed.receiptCid ||
    receipt.sourceBindings.ctsVtsWidenedEvidenceSha256 !== sha256Utf8(widenedRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K widened evidence CID/SHA mismatch: receipt=${String(cr.ctsVtsWidenedCommitted?.receiptCid)}, disk=${widenedParsed.receiptCid}.`,
    );
  }
  const k4RerunRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsK4RerunEvidencePath),
    "utf8",
  );
  const k4RerunParsed = JSON.parse(k4RerunRaw) as K4RerunReceipt;
  try {
    verifyK4GreenCrossRerunReceipt(k4RerunParsed, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `verify.ctsVtsK4RerunCommitted: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    cr.ctsVtsK4RerunCommitted?.receiptCid !== k4RerunParsed.receiptCid ||
    receipt.sourceBindings.ctsVtsK4RerunEvidenceSha256 !== sha256Utf8(k4RerunRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K K4 re-run evidence CID/SHA mismatch: receipt=${String(cr.ctsVtsK4RerunCommitted?.receiptCid)}, disk=${k4RerunParsed.receiptCid}.`,
    );
  }
  const aiueosSubjectRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsAiueosSubjectEvidencePath),
    "utf8",
  );
  const aiueosSubjectParsed = JSON.parse(aiueosSubjectRaw) as AiueosSubjectReceipt;
  try {
    verifyAiueosSubjectReceipt(aiueosSubjectParsed, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `verify.ctsVtsAiueosSubjectCommitted: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    cr.ctsVtsAiueosSubjectCommitted?.receiptCid !== aiueosSubjectParsed.receiptCid ||
    receipt.sourceBindings.ctsVtsAiueosSubjectEvidenceSha256 !== sha256Utf8(aiueosSubjectRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K AIUEOS-subject evidence CID/SHA mismatch: receipt=${String(cr.ctsVtsAiueosSubjectCommitted?.receiptCid)}, disk=${aiueosSubjectParsed.receiptCid}.`,
    );
  }
  const k10CddRaw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsK10CddEvidencePath),
    "utf8",
  );
  const k10CddParsed = JSON.parse(k10CddRaw) as K10CddReceipt;
  try {
    verifyK10CddReceipt(k10CddParsed, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `verify.ctsVtsK10CddCommitted: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    cr.ctsVtsK10CddCommitted?.receiptCid !== k10CddParsed.receiptCid ||
    receipt.sourceBindings.ctsVtsK10CddEvidenceSha256 !== sha256Utf8(k10CddRaw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K K10 CDD evidence CID/SHA mismatch: receipt=${String(cr.ctsVtsK10CddCommitted?.receiptCid)}, disk=${k10CddParsed.receiptCid}.`,
    );
  }
  const k11Raw = readFileSync(
    resolve(repoRoot, receipt.sourceBindings.ctsVtsK11FrameworkMeijiEvidencePath),
    "utf8",
  );
  const k11Parsed = JSON.parse(k11Raw) as K11FrameworkMeijiReceipt;
  try {
    verifyK11FrameworkMeijiReceipt(k11Parsed, { repoRoot, requireLiveExecution: true });
  } catch (err) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `verify.ctsVtsK11FrameworkMeijiCommitted: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    cr.ctsVtsK11FrameworkMeijiCommitted?.receiptCid !== k11Parsed.receiptCid ||
    receipt.sourceBindings.ctsVtsK11FrameworkMeijiEvidenceSha256 !== sha256Utf8(k11Raw)
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_CID_MISMATCH",
      `Committed Gate K K11 Framework/Meiji evidence CID/SHA mismatch: receipt=${String(cr.ctsVtsK11FrameworkMeijiCommitted?.receiptCid)}, disk=${k11Parsed.receiptCid}.`,
    );
  }
  if (
    receipt.summary?.allElevenGatesPassed !== true ||
    receipt.summary.gateCount !== 11 ||
    receipt.summary.verifiedChildReceiptCount !== EXPECTED_CHILD_RECEIPT_COUNT
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_CHILD_RECEIPT_INVALID",
      `Composite readiness summary must confirm allElevenGatesPassed=true, gateCount=11, and verifiedChildReceiptCount=${EXPECTED_CHILD_RECEIPT_COUNT}.`,
    );
  }

  // 6. Validate all 36 LineageOS 24 surfaces in conformance matrix
  const matrix = receipt.lineage24ConformanceMatrix;
  if (
    !matrix ||
    matrix.totalSurfaceCount !== EXPECTED_LINEAGE24_SURFACE_COUNT ||
    !Array.isArray(matrix.surfaces) ||
    matrix.surfaces.length !== EXPECTED_LINEAGE24_SURFACE_COUNT ||
    matrix.zeroScoreInflationConfirmed !== true ||
    matrix.physicalScorePct !== 0 ||
    matrix.strictHardwareVerified !== false ||
    matrix.requiresOwnerPhysicalGate !== true ||
    matrix.headlessProtocolContractVerifiedCount !== UI_SHELL_HEADLESS_SURFACE_IDS.length ||
    matrix.interactiveCuttlefishGuiVerifiedCount !== CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS.length ||
    matrix.counts.implementedInOracleOrQemu !== 31 ||
    matrix.counts.remainingPreHardwareEngineeringGap !== 0 ||
    matrix.counts.requiresPhysical7735hsOrThirdPartyReadback !== 5
  ) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      "Composite receipt 36-surface LineageOS 24 conformance matrix is incomplete or violates zero-score-inflation.",
    );
  }
  const canonicalIds = new Set(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.map((s) => s.id));
  const seenMatrixIds = new Set<string>();
  for (const entry of matrix.surfaces) {
    if (!canonicalIds.has(entry.id) || seenMatrixIds.has(entry.id)) {
      throw new P5ReadinessSuiteError(
        "ERR_LINEAGE24_SURFACE_MISSING",
        `Composite receipt conformance matrix has invalid/duplicate surface id '${String(entry.id)}'.`,
      );
    }
    seenMatrixIds.add(entry.id);
    if (
      !VALID_CONFORMANCE_CATEGORIES.has(entry.category) ||
      entry.countsTowardPhysicalP5Score !== false ||
      entry.physicalScorePct !== 0 ||
      entry.strictHardwareVerified !== false ||
      entry.requiresOwnerPhysicalGate !== true
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Composite receipt surface ${entry.id} violates conformance category or KOTOBA-296 physical gate.`,
      );
    }
    if (
      CANONICAL_PHYSICAL_ONLY_SURFACE_SET.has(entry.id) &&
      entry.category !== "requiresPhysical7735hsOrThirdPartyReadback"
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Composite receipt illegally promoted physical-only surface '${entry.id}' to '${entry.category}'.`,
      );
    }
    if (CANONICAL_UI_SHELL_HEADLESS_SURFACE_SET.has(entry.id)) {
      if (
        entry.category !== "implementedInOracleOrQemu" ||
        entry.headlessProtocolContractVerified !== true ||
        entry.interactiveCuttlefishGuiVerified !== true ||
        entry.gapVerifierChecksPassed !== true ||
        !entry.evidenceGates.includes("gateH_cuttlefishInteractiveGui")
      ) {
        throw new P5ReadinessSuiteError(
          "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
          `Composite receipt UI/Shell surface '${entry.id}' missing Gate G + Gate H interactive Cuttlefish GUI verification.`,
        );
      }
    } else if (entry.interactiveCuttlefishGuiVerified !== false) {
      throw new P5ReadinessSuiteError(
        "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
        `Composite receipt non-GUI surface '${entry.id}' must keep interactiveCuttlefishGuiVerified=false.`,
      );
    }
  }
  if (seenMatrixIds.size !== EXPECTED_LINEAGE24_SURFACE_COUNT) {
    throw new P5ReadinessSuiteError(
      "ERR_LINEAGE24_SURFACE_MISSING",
      `Composite receipt conformance matrix missing canonical surfaces: ${seenMatrixIds.size}/${EXPECTED_LINEAGE24_SURFACE_COUNT}.`,
    );
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseReadinessCliArgs(argv: string[]): ParsedReadinessCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new P5ReadinessSuiteError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical reference host/KVM (${token}); readiness suite never touches physical 7735hs-609d34 or glkvm.local.`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new P5ReadinessSuiteError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val)) {
        throw new P5ReadinessSuiteError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
      if (val !== "awai-vm-android") {
        throw new P5ReadinessSuiteError(
          "ERR_UNKNOWN_FLAG",
          `Unsupported --vm-kind=${val}: only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new P5ReadinessSuiteError(
        "ERR_SECTOR_SIZE_NOT_512E",
        "4Kn sector geometry is refused fail-closed; 7735HS strictly requires 512e (logicalSectorBytes=512).",
      );
    }
    if (
      token === "--logical-sector-bytes" ||
      token.startsWith("--logical-sector-bytes=") ||
      token === "--sector-size" ||
      token.startsWith("--sector-size=")
    ) {
      const raw = token.includes("=")
        ? token.slice(token.indexOf("=") + 1)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (num !== EXPECTED_LOGICAL_SECTOR_BYTES) {
        throw new P5ReadinessSuiteError(
          "ERR_SECTOR_SIZE_NOT_512E",
          `Rejected logical sector size '${raw}': only 512 (512e) is permitted; 4Kn refused fail-closed.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new P5ReadinessSuiteError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (LineageOS 24) runtime fallback is strictly forbidden (AGENTS.md / ADR-0026 D18).",
      );
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=")
    ) {
      throw new P5ReadinessSuiteError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 strictly forbids bypassing requiresOwnerPhysicalGate or promoting pre-hardware readiness to physical acceptance.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (!Number.isFinite(num) || num !== 0) {
        throw new P5ReadinessSuiteError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain strictly 0 (KOTOBA-296).`,
        );
      }
    }
  }

  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        mode: { type: "string" },
        "dry-run": { type: "boolean", default: false },
        write: { type: "string" },
        "write-evidence": { type: "string" },
        out: { type: "string" },
        verify: { type: "string" },
        "vm-kind": { type: "string" },
        "logical-sector-bytes": { type: "string" },
        "sector-size": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5ReadinessSuiteError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  let dryRun = Boolean(parsed.values["dry-run"]);
  if (typeof parsed.values.mode === "string") {
    if (parsed.values.mode !== "dry-run" && parsed.values.mode !== "seal") {
      throw new P5ReadinessSuiteError(
        "ERR_UNKNOWN_FLAG",
        `Unsupported --mode '${parsed.values.mode}': expected 'dry-run' or 'seal'.`,
      );
    }
    dryRun = parsed.values.mode === "dry-run";
  }

  const writePath =
    typeof parsed.values.write === "string"
      ? parsed.values.write
      : typeof parsed.values["write-evidence"] === "string"
        ? parsed.values["write-evidence"]
        : null;
  const outPath =
    writePath ?? (typeof parsed.values.out === "string" ? parsed.values.out : null);

  return {
    dryRun,
    hasExplicitWrite: writePath !== null,
    outPath,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
  };
}

export async function runReadinessSuiteCli(
  argv: string[],
  options: Omit<RunReadinessSuiteOptions, "dryRun"> = {},
): Promise<
  | ReadinessSuiteOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    }
> {
  const cli = parseReadinessCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    try {
      assertNoSecretMaterialInReceipt(raw);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new P5ReadinessSuiteError("ERR_RECEIPT_SECRET_LEAK", msg);
    }
    const receipt = JSON.parse(raw) as ReadinessSuiteOutput;
    return verify7735hsP5ReadinessReceipt(receipt, { repoRoot });
  }

  const output = await run7735hsP5ReadinessSuite({
    ...options,
    repoRoot,
    dryRun: cli.dryRun,
  });

  if (cli.outPath && (cli.hasExplicitWrite || !cli.dryRun)) {
    const absOut = resolve(cli.outPath);
    const jsonText = `${JSON.stringify(output, null, 2)}\n`;
    assertNoSecretMaterialInReceipt(jsonText);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, jsonText, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  runReadinessSuiteCli(process.argv.slice(2))
    .then((result) => {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    })
    .catch((err) => {
      if (err instanceof P5ReadinessSuiteError) {
        process.stderr.write(
          `${JSON.stringify({ ok: false, errorCode: err.code, message: err.message })}\n`,
        );
        process.exitCode = 2;
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        process.stderr.write(
          `${JSON.stringify({ ok: false, errorCode: "ERR_UNEXPECTED", message: msg })}\n`,
        );
        process.exitCode = 1;
      }
    });
}
