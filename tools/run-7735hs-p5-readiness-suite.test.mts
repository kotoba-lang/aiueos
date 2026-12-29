import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import { runOracleHarness } from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  CANONICAL_LINEAGE24_VERIFICATION_SURFACES,
} from "./build-7735hs-p5-manifest.mts";
import { runP5AcceptHarness, type HostQemuTooling } from "./p5-7735hs-accept.mts";
import { run7735hsLiveQemu, type LiveQemuReceiptOutput } from "./run-7735hs-live-qemu.mts";
import {
  generateEphemeralVerificationKeyring,
  run7735hsSecureBootAvbVerification,
  type SecureBootAvbReceiptOutput,
} from "./verify-7735hs-secure-boot-avb.mts";
import {
  runLineageos24GapSurfaceVerification,
  type Lineageos24GapClosureReceiptOutput,
} from "./verify-lineageos24-gap-surfaces.mts";
import {
  runLineageos24UiShellContractsVerification,
  UI_SHELL_HEADLESS_SURFACE_IDS,
  type UiShellContractsReceiptOutput,
} from "./verify-lineageos24-ui-shell-contracts.mts";
import {
  runCuttlefishInteractiveGuiVerification,
  type CuttlefishGuiReceiptOutput,
} from "./verify-cuttlefish-interactive-gui.mts";
import {
  runLiveOvmfSecureBootVerification,
  type LiveOvmfSecureBootReceiptOutput,
} from "./verify-live-ovmf-secureboot.mts";
import {
  runZygoteArtDexOracleVerification,
  type ZygoteArtOracleReceiptOutput,
} from "./verify-zygote-art-dex-oracle.mts";
import {
  runCtsVtsDifferentialOracleVerification,
  type CtsVtsOracleReceiptOutput,
} from "./verify-cts-vts-differential-oracle.mts";
import {
  CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
  DEFAULT_CTS_VTS_ORACLE_EVIDENCE_REL,
  DEFAULT_CUTTLEFISH_GUI_EVIDENCE_REL,
  DEFAULT_GAP_CLOSURE_EVIDENCE_REL,
  DEFAULT_LIVE_OVMF_SECBOOT_EVIDENCE_REL,
  DEFAULT_LIVE_QEMU_EVIDENCE_REL,
  DEFAULT_SECURE_BOOT_EVIDENCE_REL,
  DEFAULT_UI_SHELL_CONTRACTS_EVIDENCE_REL,
  DEFAULT_ZYGOTE_ART_ORACLE_EVIDENCE_REL,
  P5ReadinessSuiteError,
  PHYSICAL_HANDOFF_SCHEMA,
  READINESS_RECEIPT_CID_TYPE,
  READINESS_RECEIPT_SCHEMA,
  parseReadinessCliArgs,
  run7735hsP5ReadinessSuite,
  verify7735hsP5ReadinessReceipt,
  type ReadinessSuiteOutput,
} from "./run-7735hs-p5-readiness-suite.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const SUITE_SCRIPT_PATH = resolve(REPO_ROOT, "tools/run-7735hs-p5-readiness-suite.mts");
const COMMITTED_READINESS_EVIDENCE_PATH = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-p5-readiness-20261216.json",
);

const DETERMINISTIC_QEMU_TOOLING: HostQemuTooling = {
  qemuBinary: "/usr/bin/qemu-system-x86_64",
  qemuVersion: "QEMU emulator version 11.1.3",
  ovmfCodePath: "/usr/share/OVMF/OVMF_CODE.fd",
  readyForLocalQemuRun: true,
};

function assertSuiteErrorCode(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof P5ReadinessSuiteError, `Expected P5ReadinessSuiteError, got ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected error code ${expectedCode}, got ${err.code}: ${err.message}`);
    return true;
  });
}

async function assertAsyncSuiteErrorCode(
  fn: () => Promise<unknown>,
  expectedCode: string,
): Promise<void> {
  await assert.rejects(fn, (err: unknown) => {
    assert.ok(err instanceof P5ReadinessSuiteError, `Expected P5ReadinessSuiteError, got ${String(err)}`);
    assert.equal(err.code, expectedCode, `Expected error code ${expectedCode}, got ${err.code}: ${err.message}`);
    return true;
  });
}

test("full 11-gate 7735HS P5 readiness suite produces reproducible verifiable DAG-CBOR CIDv1 composite receipt with physicalScorePct=0", async () => {
  const fixedKeyring = generateEphemeralVerificationKeyring();
  const run1 = await run7735hsP5ReadinessSuite({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    keyring: fixedKeyring,
  });
  const run2 = await run7735hsP5ReadinessSuite({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    keyring: fixedKeyring,
  });

  // Reproducible CIDv1 when given identical inputs
  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, READINESS_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, READINESS_RECEIPT_CID_TYPE);

  // Strict KOTOBA-296 anti-conflation invariants
  assert.equal(run1.evidenceLevel, "pre-hardware-composite");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.vmKind, "awai-vm-android");
  assert.equal(run1.noLinuxVmPremise, true);
  assert.equal(run1.noAospRuntimeFallback, true);
  assert.equal(run1.runtimeFallbackToLineageOs, false);
  assert.equal(run1.logicalSectorBytes, 512);
  assert.equal(run1.reject4Kn, true);

  // All 5 sub-gates passed with canonical counts
  assert.equal(run1.gates.gateA_manifest.passed, true);
  assert.equal(run1.gates.gateA_manifest.scorecardRowCount, 55);
  assert.equal(run1.gates.gateA_manifest.scorecardWeightSum, 100);
  assert.equal(run1.gates.gateA_manifest.lineage24SurfaceCount, 36);
  assert.equal(run1.gates.gateA_manifest.yellowCarpBlobCount, 12);
  assert.equal(run1.gates.gateA_manifest.gptPartitionCount, 14);

  assert.equal(run1.gates.gateB_liveQemu.passed, true);
  assert.equal(run1.gates.gateB_liveQemu.evidenceLevel, "qemu");
  assert.equal(run1.gates.gateB_liveQemu.physicalScorePct, 0);

  assert.equal(run1.gates.gateC_secureBootAvb2.passed, true);
  assert.equal(run1.gates.gateC_secureBootAvb2.greenCrossEgress, "off");
  assert.equal(run1.gates.gateC_secureBootAvb2.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(run1.gates.gateC_secureBootAvb2.physicalScorePct, 0);

  assert.equal(run1.gates.gateD_aospOracleAndLineage24Matrix.passed, true);
  assert.equal(run1.gates.gateD_aospOracleAndLineage24Matrix.goldenVectorFamilyCount, 6);
  assert.equal(
    run1.gates.gateD_aospOracleAndLineage24Matrix.goldenVectorPassedCaseCount,
    run1.gates.gateD_aospOracleAndLineage24Matrix.goldenVectorCaseCount,
  );
  assert.equal(run1.gates.gateD_aospOracleAndLineage24Matrix.lineage24SurfaceCount, 36);

  assert.equal(run1.gates.gateE_p5AcceptAndPhysicalHandoff.passed, true);
  assert.equal(run1.gates.gateE_p5AcceptAndPhysicalHandoff.handoffSchema, PHYSICAL_HANDOFF_SCHEMA);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.passed, true);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.evidenceLevel, "protocol-verifier");
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.closedGapSurfaceCount, 11);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.remainingPreHardwareGapCount, 3);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.preservedPhysicalOnlyCount, 5);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.physicalScorePct, 0);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.strictHardwareVerified, false);
  assert.equal(run1.gates.gateF_lineage24GapSurfaceVerifiers.requiresOwnerPhysicalGate, true);
  assert.equal(run1.gates.gateG_uiShellHeadlessContracts.passed, true);
  assert.equal(
    run1.gates.gateG_uiShellHeadlessContracts.evidenceLevel,
    "headless-protocol-contract",
  );
  assert.equal(
    run1.gates.gateG_uiShellHeadlessContracts.headlessProtocolContractVerifiedCount,
    3,
  );
  assert.equal(
    run1.gates.gateG_uiShellHeadlessContracts.interactiveCuttlefishGuiVerifiedCount,
    0,
  );
  assert.equal(
    run1.gates.gateG_uiShellHeadlessContracts.promotesToImplementedInOracleOrQemu,
    false,
  );
  assert.equal(run1.gates.gateG_uiShellHeadlessContracts.physicalScorePct, 0);
  assert.equal(run1.gates.gateG_uiShellHeadlessContracts.strictHardwareVerified, false);
  assert.equal(run1.gates.gateG_uiShellHeadlessContracts.requiresOwnerPhysicalGate, true);
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.passed, true);
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.evidenceLevel, "cuttlefish");
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.targetSerial, "127.0.0.1:6520");
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.targetProductDevice, "vsoc_x86_64_only");
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.targetBuildRelease, "17");
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.physicalScorePct, 0);
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.strictHardwareVerified, false);
  assert.equal(run1.gates.gateH_cuttlefishInteractiveGui.requiresOwnerPhysicalGate, true);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.passed, true);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.evidenceLevel, "qemu");
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.keyCustodyPosture, "ZERO_PRIVATE_KEYS");
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.liveTrialsPassedCount, 3);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.positiveSignedExecuted, true);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.negativeUnsignedRefused, true);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.negativeTamperedRefused, true);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.physicalScorePct, 0);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.strictHardwareVerified, false);
  assert.equal(run1.gates.gateI_liveOvmfSecureBoot.requiresOwnerPhysicalGate, true);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.passed, true);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.evidenceLevel, "cuttlefish");
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.targetSerial, "127.0.0.1:6520");
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.targetProductDevice, "vsoc_x86_64_only");
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.targetBuildRelease, "17");
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.appProcess64ElfMachine, 62);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.aospDexVmOpcodeCount, 16);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.dalvikVmPositiveParityCount, 5);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.dalvikVmNegativeRefusedCount, 4);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.remoteTmpCleanupVerified, true);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.liveApkHasV2AndV3Schemes, true);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.physicalScorePct, 0);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.strictHardwareVerified, false);
  assert.equal(run1.gates.gateJ_zygoteArtDexOracle.requiresOwnerPhysicalGate, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.passed, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.evidenceLevel, "cuttlefish");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.targetSerial, "127.0.0.1:6520");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.targetProductDevice, "vsoc_x86_64_only");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.targetBuildRelease, "17");
  assert.ok(run1.gates.gateK_ctsVtsDifferentialOracle.binderServiceCount >= 100);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.selinuxMode, "Enforcing");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.linker64ElfMachine, 62);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.libcPtTlsPresent, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.linkerDefaultNamespaceIsolated, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.liveApkHasV2AndV3Schemes, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.greenCrossBaselineCounted, false);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.baselineK4Status, "fail");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.k4RecordedReplay.status, "fail");
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.subsetDomainCount, 4);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.passedDomainCount, 3);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.nonDestructiveReadOnly, true);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.physicalScorePct, 0);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.strictHardwareVerified, false);
  assert.equal(run1.gates.gateK_ctsVtsDifferentialOracle.requiresOwnerPhysicalGate, true);
  assert.equal(run1.summary.allElevenGatesPassed, true);
  assert.equal(run1.summary.gateCount, 11);
  assert.equal(run1.summary.verifiedChildReceiptCount, 25);
  assert.equal(run1.summary.liveCtsVtsSubsetDomainsPassedCount, 3);
  assert.equal(run1.summary.liveCtsVtsVerifiedSurfaceCount, 17);
  assert.equal(run1.summary.implementedInOracleOrQemuCount, 31);
  assert.equal(run1.summary.remainingPreHardwareEngineeringGapCount, 0);
  assert.equal(run1.summary.requiresPhysical7735hsOrThirdPartyReadbackCount, 5);
  assert.equal(run1.summary.headlessProtocolContractVerifiedCount, 3);
  assert.equal(run1.summary.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(run1.summary.liveOvmfSecureBootTrialsPassedCount, 3);
  assert.equal(run1.summary.liveZygoteArtPositiveParityCount, 5);
  assert.equal(run1.summary.liveZygoteArtNegativeRefusedCount, 4);
  assert.equal(run1.ownerPhysicalHandoff.physicalScorePct, 0);
  assert.equal(run1.ownerPhysicalHandoff.strictHardwareVerified, false);
  assert.equal(run1.ownerPhysicalHandoff.requiresOwnerPhysicalGate, true);
  assert.equal(run1.ownerPhysicalHandoff.thirdPartyReadbackRequired, true);
  assert.equal(run1.ownerPhysicalHandoff.verifierMustDifferFromExecutor, true);

  // Post-seal verifier succeeds
  const verified = verify7735hsP5ReadinessReceipt(run1, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.physicalScorePct, 0);
  assert.equal(verified.strictHardwareVerified, false);
  assert.equal(verified.requiresOwnerPhysicalGate, true);
});

test("36-surface LineageOS 24 conformance matrix covers all 36 surfaces with zero score inflation and rejects missing surface", async () => {
  const fixedKeyring = generateEphemeralVerificationKeyring();
  const receipt = await run7735hsP5ReadinessSuite({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    keyring: fixedKeyring,
  });

  const matrix = receipt.lineage24ConformanceMatrix;
  assert.equal(matrix.totalSurfaceCount, 36);
  assert.equal(matrix.surfaces.length, 36);
  assert.equal(matrix.byLayer.length, 10);
  assert.equal(
    matrix.counts.implementedInOracleOrQemu +
      matrix.counts.remainingPreHardwareEngineeringGap +
      matrix.counts.requiresPhysical7735hsOrThirdPartyReadback,
    36,
  );
  assert.equal(matrix.counts.implementedInOracleOrQemu, 31);
  assert.equal(matrix.counts.remainingPreHardwareEngineeringGap, 0);
  assert.equal(matrix.counts.requiresPhysical7735hsOrThirdPartyReadback, 5);
  assert.equal(matrix.headlessProtocolContractVerifiedCount, 3);
  assert.equal(matrix.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(matrix.zeroScoreInflationConfirmed, true);
  assert.equal(matrix.physicalScorePct, 0);
  assert.equal(matrix.strictHardwareVerified, false);
  assert.equal(matrix.requiresOwnerPhysicalGate, true);

  const headlessSet = new Set<string>(UI_SHELL_HEADLESS_SURFACE_IDS);
  for (const s of matrix.surfaces) {
    assert.equal(s.countsTowardPhysicalP5Score, false);
    assert.equal(s.physicalScorePct, 0);
    assert.equal(s.strictHardwareVerified, false);
    assert.equal(s.requiresOwnerPhysicalGate, true);
    if (headlessSet.has(s.id)) {
      assert.equal(s.category, "implementedInOracleOrQemu");
      assert.equal(s.headlessProtocolContractVerified, true);
      assert.equal(s.interactiveCuttlefishGuiVerified, true);
      assert.equal(s.gapVerifierChecksPassed, true);
    } else {
      assert.equal(s.headlessProtocolContractVerified, false);
      assert.equal(s.interactiveCuttlefishGuiVerified, false);
    }
  }

  // Fail-closed: missing surface from 36-surface set
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        surfacesOverride: CANONICAL_LINEAGE24_VERIFICATION_SURFACES.slice(0, 35),
      }),
    "ERR_LINEAGE24_SURFACE_MISSING",
  );

  // Fail-closed: missing classification for one canonical surface
  const missingClassification = { ...CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS };
  delete missingClassification["L9.4-browser-cssom-dapp-launch"];
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        surfaceClassificationsOverride: missingClassification,
      }),
    "ERR_LINEAGE24_SURFACE_MISSING",
  );

  // Fail-closed KOTOBA-296: promoting a physical-hardware-only surface into implementedInOracleOrQemu is refused
  const promotedPhysicalSurface = {
    ...CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
    "L3.2-yellow-carp-12-blobs-firmware": {
      category: "implementedInOracleOrQemu" as const,
      evidenceGates: ["gateF_lineage24GapSurfaceVerifiers"],
      rationale: "illegal promotion attempt",
    },
  };
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        surfaceClassificationsOverride: promotedPhysicalSurface,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // Fail-closed: claiming Gate F closure for an unverified remaining gap surface is refused
  const unbackedGateFSurface = {
    ...CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
    "L9.4-browser-cssom-dapp-launch": {
      category: "implementedInOracleOrQemu" as const,
      evidenceGates: ["gateF_lineage24GapSurfaceVerifiers"],
      rationale: "unbacked Gate F claim",
    },
  };
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        surfaceClassificationsOverride: unbackedGateFSurface,
      }),
    "ERR_GAP_VERIFIER_MISSING_RECEIPT",
  );

  // Fail-closed KOTOBA-296 anti-inflation: promoting L7.2/L9.1/L9.4 via Gate G without interactive Cuttlefish GUI is refused
  const inflatedGateGSurface = {
    ...CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
    "L7.2-input-kbd-pointer-ime-jp": {
      category: "implementedInOracleOrQemu" as const,
      evidenceGates: ["gateA_manifest", "gateG_uiShellHeadlessContracts"],
      rationale: "illegal anti-inflation promotion without live Cuttlefish GUI",
    },
  };
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        surfaceClassificationsOverride: inflatedGateGSurface,
      }),
    "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
  );
});

test("fail-closed: rejects tampered child receipt CIDs across all 11 sub-gates and tampered composite receipt", async () => {
  const fixedKeyring = generateEphemeralVerificationKeyring();
  const tamperedCid = "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

  // Gate A: tampered manifest CID
  const badManifest = structuredClone(build7735hsP5Manifest({ repoRoot: REPO_ROOT }));
  badManifest.manifestCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        manifestOverride: badManifest,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate B (dry-run): tampered live QEMU dry-run CID
  const badQemuDryRun = structuredClone(
    await run7735hsLiveQemu(["--dry-run"], {
      repoRoot: REPO_ROOT,
      detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    }),
  );
  badQemuDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        liveQemuDryRunOverride: badQemuDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate B (committed): tampered committed live QEMU CID
  const badQemuCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_LIVE_QEMU_EVIDENCE_REL), "utf8"),
  ) as LiveQemuReceiptOutput;
  badQemuCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        liveQemuCommittedOverride: badQemuCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate C (dry-run): tampered Secure Boot dry-run CID
  const badSecureBootDryRun = structuredClone(
    run7735hsSecureBootAvbVerification({ repoRoot: REPO_ROOT, keyring: fixedKeyring }),
  );
  badSecureBootDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        secureBootDryRunOverride: badSecureBootDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate C (committed): tampered committed Secure Boot CID
  const badSecureBootCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_SECURE_BOOT_EVIDENCE_REL), "utf8"),
  ) as SecureBootAvbReceiptOutput;
  badSecureBootCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        secureBootCommittedOverride: badSecureBootCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate D: tampered AOSP oracle CID
  const badOracle = structuredClone(runOracleHarness(["--mode", "validate-only"], { repoRoot: REPO_ROOT }));
  badOracle.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        aospOracleOverride: badOracle,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate E (qemu-mimic): tampered p5-accept CID
  const badP5Mimic = structuredClone(
    runP5AcceptHarness(["--mode", "qemu-mimic", "--dry-run"], {
      repoRoot: REPO_ROOT,
      detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    }),
  );
  badP5Mimic.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        p5AcceptQemuMimicOverride: badP5Mimic,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate F (dry-run): tampered gap-closure dry-run CID
  const badGapDryRun = structuredClone(
    runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, dryRun: true }),
  );
  badGapDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        gapClosureDryRunOverride: badGapDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate F (committed): tampered committed gap-closure CID
  const badGapCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_GAP_CLOSURE_EVIDENCE_REL), "utf8"),
  ) as Lineageos24GapClosureReceiptOutput;
  badGapCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        gapClosureCommittedOverride: badGapCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate G (dry-run): tampered UI/Shell contracts dry-run CID
  const badUiShellDryRun = structuredClone(
    runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, dryRun: true }),
  );
  badUiShellDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        uiShellContractsDryRunOverride: badUiShellDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate G (committed): tampered committed UI/Shell contracts CID
  const badUiShellCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_UI_SHELL_CONTRACTS_EVIDENCE_REL), "utf8"),
  ) as UiShellContractsReceiptOutput;
  badUiShellCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        uiShellContractsCommittedOverride: badUiShellCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate H (dry-run): tampered Cuttlefish GUI dry-run CID
  const badCuttlefishDryRun = structuredClone(
    runCuttlefishInteractiveGuiVerification({ repoRoot: REPO_ROOT, mode: "dry-run" }),
  );
  badCuttlefishDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        cuttlefishGuiDryRunOverride: badCuttlefishDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate H (committed): tampered committed Cuttlefish GUI live CID
  const badCuttlefishCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_CUTTLEFISH_GUI_EVIDENCE_REL), "utf8"),
  ) as CuttlefishGuiReceiptOutput;
  badCuttlefishCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        cuttlefishGuiCommittedOverride: badCuttlefishCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate I (dry-run): tampered live OVMF Secure Boot dry-run CID
  const badOvmfSecbootDryRun = structuredClone(
    runLiveOvmfSecureBootVerification({ repoRoot: REPO_ROOT, mode: "dry-run" }),
  );
  badOvmfSecbootDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        liveOvmfSecureBootDryRunOverride: badOvmfSecbootDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate I (committed): tampered committed live OVMF Secure Boot CID
  const badOvmfSecbootCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_LIVE_OVMF_SECBOOT_EVIDENCE_REL), "utf8"),
  ) as LiveOvmfSecureBootReceiptOutput;
  badOvmfSecbootCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        liveOvmfSecureBootCommittedOverride: badOvmfSecbootCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate J (dry-run): tampered Zygote/ART oracle dry-run CID
  const badZygoteArtDryRun = structuredClone(
    runZygoteArtDexOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" }),
  );
  badZygoteArtDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        zygoteArtOracleDryRunOverride: badZygoteArtDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate J (committed): tampered committed Zygote/ART oracle CID
  const badZygoteArtCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_ZYGOTE_ART_ORACLE_EVIDENCE_REL), "utf8"),
  ) as ZygoteArtOracleReceiptOutput;
  badZygoteArtCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        zygoteArtOracleCommittedOverride: badZygoteArtCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate K (dry-run): tampered CTS/VTS oracle dry-run CID
  const badCtsVtsDryRun = structuredClone(
    runCtsVtsDifferentialOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" }),
  );
  badCtsVtsDryRun.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        ctsVtsOracleDryRunOverride: badCtsVtsDryRun,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Gate K (committed): tampered committed CTS/VTS oracle CID
  const badCtsVtsCommitted = JSON.parse(
    readFileSync(resolve(REPO_ROOT, DEFAULT_CTS_VTS_ORACLE_EVIDENCE_REL), "utf8"),
  ) as CtsVtsOracleReceiptOutput;
  badCtsVtsCommitted.receiptCid = tamperedCid;
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
        keyring: fixedKeyring,
        ctsVtsOracleCommittedOverride: badCtsVtsCommitted,
      }),
    "ERR_CHILD_RECEIPT_CID_MISMATCH",
  );

  // Post-seal composite receipt tamper
  const validReceipt = await run7735hsP5ReadinessSuite({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    keyring: fixedKeyring,
  });
  const tamperedComposite = structuredClone(validReceipt);
  tamperedComposite.note = "tampered note after sealing";
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(tamperedComposite, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("fail-closed: rejects 4Kn sector size, awai-vm-linux premise, missing owner gate, physicalScorePct > 0, and secret leak", async () => {
  const fixedKeyring = generateEphemeralVerificationKeyring();

  // 4Kn sector size in options
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        logicalSectorBytesOverride: 4096,
      }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );

  // Retired awai-vm-linux premise in options
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        vmKindOverride: "awai-vm-linux",
      }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );

  // Missing owner physical gate
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        requiresOwnerPhysicalGateOverride: false,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // physicalScorePct > 0 promotion attempt
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        requestedPhysicalScorePct: 15,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // strictHardwareVerified = true promotion attempt
  await assertAsyncSuiteErrorCode(
    () =>
      run7735hsP5ReadinessSuite({
        repoRoot: REPO_ROOT,
        dryRun: true,
        strictHardwareVerifiedOverride: true,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // Post-seal verifier checks on mutated receipts
  const baseline = await run7735hsP5ReadinessSuite({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => DETERMINISTIC_QEMU_TOOLING,
    keyring: fixedKeyring,
  });

  const promotedScore = structuredClone(baseline) as unknown as Record<string, unknown>;
  promotedScore.physicalScorePct = 100;
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(promotedScore as unknown as ReadinessSuiteOutput, { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const missingOwnerGate = structuredClone(baseline) as unknown as Record<string, unknown>;
  missingOwnerGate.requiresOwnerPhysicalGate = false;
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(missingOwnerGate as unknown as ReadinessSuiteOutput, { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const sector4Kn = structuredClone(baseline) as unknown as Record<string, unknown>;
  sector4Kn.logicalSectorBytes = 4096;
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(sector4Kn as unknown as ReadinessSuiteOutput, { repoRoot: REPO_ROOT }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );

  const linuxVm = structuredClone(baseline) as unknown as Record<string, unknown>;
  linuxVm.vmKind = "awai-vm-linux";
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(linuxVm as unknown as ReadinessSuiteOutput, { repoRoot: REPO_ROOT }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );

  const secretLeak = structuredClone(baseline);
  secretLeak.note = ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic-test-leak"].join("");
  assertSuiteErrorCode(
    () => verify7735hsP5ReadinessReceipt(secretLeak, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_SECRET_LEAK",
  );
});

test("fail-closed CLI parser rejects prohibited flags (4Kn, awai-vm-linux, physical score promotion, protected physical hosts)", () => {
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--4kn"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--sector-size", "4096"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--logical-sector-bytes=4096"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--linux-vm"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--vm-kind", "awai-vm-linux"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--vm-kind=lima-linux"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--skip-owner-physical-gate"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--count-qemu-as-physical"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--strict-hardware-verified"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--physical-score-pct", "50"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--allow-otehon-fallback"]), "ERR_OTEHON_RUNTIME_FALLBACK");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--out", "7735hs-609d34.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--out", "glkvm.local.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertSuiteErrorCode(() => parseReadinessCliArgs(["--unknown-flag"]), "ERR_UNKNOWN_FLAG");
});

test("CLI subprocess E2E: supports --dry-run, --out + --verify round-trip, and exits non-zero on prohibited flags", () => {
  const dryStdout = execFileSync(process.execPath, [SUITE_SCRIPT_PATH, "--dry-run"], {
    encoding: "utf8",
  });
  const dryJson = JSON.parse(dryStdout) as ReadinessSuiteOutput;
  assert.equal(dryJson.mode, "dry-run");
  assert.equal(dryJson.physicalScorePct, 0);
  assert.equal(dryJson.strictHardwareVerified, false);
  assert.equal(dryJson.requiresOwnerPhysicalGate, true);
  assert.equal(dryJson.summary.allElevenGatesPassed, true);
  assert.equal(dryJson.summary.gateCount, 11);
  assert.equal(dryJson.summary.verifiedChildReceiptCount, 25);
  assert.equal(dryJson.summary.headlessProtocolContractVerifiedCount, 3);
  assert.equal(dryJson.summary.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(dryJson.summary.liveOvmfSecureBootTrialsPassedCount, 3);
  assert.equal(dryJson.summary.liveZygoteArtPositiveParityCount, 5);
  assert.equal(dryJson.summary.liveZygoteArtNegativeRefusedCount, 4);

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-readiness-suite-test-"));
  try {
    const outFile = join(tmpDir, "readiness.json");
    const sealStdout = execFileSync(process.execPath, [SUITE_SCRIPT_PATH, "--out", outFile], {
      encoding: "utf8",
    });
    const sealed = JSON.parse(sealStdout) as ReadinessSuiteOutput;
    assert.equal(sealed.mode, "seal");

    const verifyStdout = execFileSync(
      process.execPath,
      [SUITE_SCRIPT_PATH, "--verify", outFile],
      { encoding: "utf8" },
    );
    const verified = JSON.parse(verifyStdout) as {
      verified: boolean;
      receiptCid: string;
      physicalScorePct: number;
      strictHardwareVerified: boolean;
      requiresOwnerPhysicalGate: boolean;
    };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, sealed.receiptCid);
    assert.equal(verified.physicalScorePct, 0);
    assert.equal(verified.strictHardwareVerified, false);
    assert.equal(verified.requiresOwnerPhysicalGate, true);

    const dryWriteFile = join(tmpDir, "readiness-dry-write.json");
    const dryWriteStdout = execFileSync(
      process.execPath,
      [SUITE_SCRIPT_PATH, "--mode", "dry-run", "--write", dryWriteFile],
      { encoding: "utf8" },
    );
    const dryWritten = JSON.parse(dryWriteStdout) as ReadinessSuiteOutput;
    assert.equal(dryWritten.mode, "dry-run");
    const verifyDryWrite = JSON.parse(
      execFileSync(process.execPath, [SUITE_SCRIPT_PATH, "--verify", dryWriteFile], {
        encoding: "utf8",
      }),
    ) as { verified: boolean; receiptCid: string };
    assert.equal(verifyDryWrite.verified, true);
    assert.equal(verifyDryWrite.receiptCid, dryWritten.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  let failedCode = "";
  try {
    execFileSync(process.execPath, [SUITE_SCRIPT_PATH, "--physical-score-pct", "10"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    const parsedErr = JSON.parse(stderr) as { ok: boolean; errorCode: string };
    assert.equal(parsedErr.ok, false);
    failedCode = parsedErr.errorCode;
  }
  assert.equal(failedCode, "ERR_PHYSICAL_GATE_VIOLATION");
});

test("committed evidence receipt docs/evidence/7735hs-p5-readiness-20261216.json passes composite CIDv1, 36-surface, and KOTOBA-296 checks", () => {
  const raw = readFileSync(COMMITTED_READINESS_EVIDENCE_PATH, "utf8");
  const receipt = JSON.parse(raw) as ReadinessSuiteOutput;
  const verified = verify7735hsP5ReadinessReceipt(receipt, { repoRoot: REPO_ROOT });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.logicalSectorBytes, 512);
  assert.equal(receipt.reject4Kn, true);
  assert.equal(receipt.vmKind, "awai-vm-android");
  assert.equal(receipt.summary.allElevenGatesPassed, true);
  assert.equal(receipt.summary.gateCount, 11);
  assert.equal(receipt.summary.verifiedChildReceiptCount, 25);
  assert.equal(receipt.summary.liveCtsVtsSubsetDomainsPassedCount, 3);
  assert.equal(receipt.summary.liveCtsVtsVerifiedSurfaceCount, 17);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.passed, true);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.passedDomainCount, 3);
  const gk = receipt.gates.gateK_ctsVtsDifferentialOracle;
  assert.equal(gk.widenedDomainCount, 5);
  assert.equal(
    gk.widenedPassedDomainCount + gk.widenedFailedDomainCount + gk.widenedNotRunDomainCount,
    5,
  );
  assert.equal(
    gk.widenedPerDomain.reduce((a, d) => a + d.pass, 0),
    gk.widenedCheckCounts.pass,
  );
  for (const id of gk.widenedVerifiedSurfaceIds) assert.ok(gk.verifiedSurfaceIds.includes(id));
  assert.ok(gk.verifiedSurfaceIds.includes("L4.3-green-cross-default-egress-off"));
  assert.equal(receipt.childReceipts.ctsVtsWidenedCommitted.gate, "K");
  assert.equal(receipt.childReceipts.ctsVtsAiueosSubjectCommitted.gate, "K");
  assert.equal(receipt.childReceipts.ctsVtsAiueosSubjectCommitted.evidenceLevel, "kvm");
  assert.equal(receipt.childReceipts.ctsVtsK10CddCommitted.gate, "K");
  assert.equal(receipt.childReceipts.ctsVtsK10CddCommitted.evidenceLevel, "cuttlefish");
  assert.deepEqual(gk.k10CddCheckCounts, { pass: 9, fail: 0, notRun: 1 });
  assert.equal(gk.k10CddStatus, "pass");
  assert.equal(receipt.childReceipts.ctsVtsK11FrameworkMeijiCommitted.gate, "K");
  assert.equal(receipt.childReceipts.ctsVtsK11FrameworkMeijiCommitted.evidenceLevel, "cuttlefish");
  assert.deepEqual(gk.k11FrameworkMeijiCheckCounts, { pass: 8, fail: 4, notRun: 0 });
  assert.equal(gk.k11FrameworkMeijiStatus, "fail");
  assert.deepEqual(gk.aiueosSubjectCheckCounts, { pass: 2, fail: 0, notRun: 58 });
  assert.deepEqual(gk.aiueosSubjectKernelLayerCheckCounts, { pass: 8, fail: 0, notRun: 0 });
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.selinuxMode, "Enforcing");
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.libcPtTlsPresent, true);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.linkerDefaultNamespaceIsolated, true);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.liveApkHasV2AndV3Schemes, true);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.greenCrossBaselineCounted, false);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.passedDomainCount, 3);
  assert.equal(receipt.gates.gateK_ctsVtsDifferentialOracle.nonDestructiveReadOnly, true);
  assert.equal(receipt.summary.implementedInOracleOrQemuCount, 31);
  assert.equal(receipt.summary.remainingPreHardwareEngineeringGapCount, 0);
  assert.equal(receipt.summary.requiresPhysical7735hsOrThirdPartyReadbackCount, 5);
  assert.equal(receipt.summary.headlessProtocolContractVerifiedCount, 3);
  assert.equal(receipt.summary.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.summary.liveOvmfSecureBootTrialsPassedCount, 3);
  assert.equal(receipt.summary.liveZygoteArtPositiveParityCount, 5);
  assert.equal(receipt.summary.liveZygoteArtNegativeRefusedCount, 4);
  assert.equal(receipt.lineage24ConformanceMatrix.counts.implementedInOracleOrQemu, 31);
  assert.equal(receipt.lineage24ConformanceMatrix.counts.remainingPreHardwareEngineeringGap, 0);
  assert.equal(receipt.lineage24ConformanceMatrix.counts.requiresPhysical7735hsOrThirdPartyReadback, 5);
  assert.equal(receipt.lineage24ConformanceMatrix.headlessProtocolContractVerifiedCount, 3);
  assert.equal(receipt.lineage24ConformanceMatrix.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.gates.gateF_lineage24GapSurfaceVerifiers.passed, true);
  assert.equal(receipt.gates.gateF_lineage24GapSurfaceVerifiers.closedGapSurfaceCount, 11);
  assert.equal(receipt.gates.gateG_uiShellHeadlessContracts.passed, true);
  assert.equal(receipt.gates.gateG_uiShellHeadlessContracts.headlessProtocolContractVerifiedCount, 3);
  assert.equal(receipt.gates.gateG_uiShellHeadlessContracts.interactiveCuttlefishGuiVerifiedCount, 0);
  assert.equal(receipt.gates.gateG_uiShellHeadlessContracts.promotesToImplementedInOracleOrQemu, false);
  assert.equal(receipt.gates.gateH_cuttlefishInteractiveGui.passed, true);
  assert.equal(receipt.gates.gateH_cuttlefishInteractiveGui.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.gates.gateH_cuttlefishInteractiveGui.evidenceLevel, "cuttlefish");
  assert.equal(receipt.gates.gateI_liveOvmfSecureBoot.passed, true);
  assert.equal(receipt.gates.gateI_liveOvmfSecureBoot.liveTrialsPassedCount, 3);
  assert.equal(receipt.gates.gateI_liveOvmfSecureBoot.keyCustodyPosture, "ZERO_PRIVATE_KEYS");
  assert.equal(receipt.gates.gateJ_zygoteArtDexOracle.passed, true);
  assert.equal(receipt.gates.gateJ_zygoteArtDexOracle.dalvikVmPositiveParityCount, 5);
  assert.equal(receipt.gates.gateJ_zygoteArtDexOracle.dalvikVmNegativeRefusedCount, 4);
  assert.equal(receipt.gates.gateJ_zygoteArtDexOracle.remoteTmpCleanupVerified, true);
  assert.equal(receipt.gates.gateJ_zygoteArtDexOracle.liveApkHasV2AndV3Schemes, true);
  assert.equal(receipt.summary.scorecardRowCount, 55);
  assert.equal(receipt.summary.scorecardWeightSum, 100);
  assert.equal(receipt.summary.lineage24SurfaceCount, 36);
  assert.equal(receipt.summary.yellowCarpBlobCount, 12);
  assert.equal(receipt.summary.gptPartitionCount, 14);
  assert.equal(receipt.summary.goldenVectorFamilyCount, 6);
  assert.equal(receipt.summary.zeroPrivateKeyMaterialConfirmed, true);
});
