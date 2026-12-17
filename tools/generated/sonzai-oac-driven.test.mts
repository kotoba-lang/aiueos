// DO NOT EDIT BY HAND.
// Generated deterministically by tools/sonzai-aiueos-codegen.mts from canonical S-form ontologies:
//   - ontology/aiueos-7735hs-sonzai.kotoba (:cid/ontology = bafyreifmog2ymu2kfirhqyrdowztfql6tpktdq3rhhncmj7bihps2ouz5u)
//   - ontology/aiueos-aosp-compat-sonzai.kotoba (:cid/ontology = bafyreibovzeyqnta3vajqn3bhgy4x7ciosmdvqsrrhrjosg2yf55mxl3cy)

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { validateProfileCharter } from "../aosp-oracle-harness.mts";
import { CANONICAL_LINEAGE24_VERIFICATION_SURFACES } from "../build-7735hs-p5-manifest.mts";
import {
  assertStrict512eSectorSize,
  assertStrictAndroidVmKind,
  assertStrictPreHardwarePhysicalGate,
  CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS,
  P5ReadinessSuiteError,
  type ReadinessSuiteOutput,
} from "../run-7735hs-p5-readiness-suite.mts";
import {
  loadAndValidateSonzaiBundle,
  parsePureKotobaSource,
} from "../sonzai-aiueos-codegen.mts";
import {
  AOSP_COMPAT_PROFILE_ANCHOR,
  CUTTLEFISH_COMPAT_LAYERS,
  EXPECTED_CHILD_RECEIPT_COUNT,
  KOTOBA_296_INVARIANTS,
  LINEAGE24_SURFACE_COUNTS,
  LINEAGE24_SURFACES,
  OTEHON_ORACLE_BASELINE,
  P5_GATE_ACTIONS,
  P5_READINESS_GATES,
  PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS,
  REFERENCE_HARDWARE_7735HS,
  SCORECARD_V1_SUMMARY,
  SONZAI_ONTOLOGY_PROVENANCE,
} from "./sonzai-7735hs-contract.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

function sha256File(relPath: string): string {
  return createHash("sha256").update(readFileSync(resolve(REPO_ROOT, relPath), "utf8"), "utf8").digest("hex");
}

test("OaC-driven SSOT CIDs match live parsed ontology modules and generated design doc header", () => {
  const bundle = loadAndValidateSonzaiBundle(REPO_ROOT);

  assert.equal(
    bundle.provenance.hardwareAndProfile.ontologyCid,
    SONZAI_ONTOLOGY_PROVENANCE.hardwareAndProfile.ontologyCid,
  );
  assert.equal(
    bundle.provenance.aospCompat.ontologyCid,
    SONZAI_ONTOLOGY_PROVENANCE.aospCompat.ontologyCid,
  );
  assert.match(bundle.provenance.hardwareAndProfile.ontologyCid, /^bafyrei[a-z2-7]{52}$/);
  assert.match(bundle.provenance.aospCompat.ontologyCid, /^bafyrei[a-z2-7]{52}$/);

  const archDoc = readFileSync(resolve(REPO_ROOT, "docs/sonzai-aiueos-architecture.generated.md"), "utf8");
  assert.ok(archDoc.includes(SONZAI_ONTOLOGY_PROVENANCE.hardwareAndProfile.ontologyCid));
  assert.ok(archDoc.includes(SONZAI_ONTOLOGY_PROVENANCE.aospCompat.ontologyCid));
});

test("OaC-driven distribution profile.json and hardware-7735hs.json preserve exact SSOT and sealed SHA-256 parity", () => {
  const bundle = loadAndValidateSonzaiBundle(REPO_ROOT);
  const profileJson = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/profile.json"), "utf8"),
  ) as Record<string, unknown>;
  const hardwareJson = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "distributions/7735hs-lineageos24/hardware-7735hs.json"), "utf8"),
  ) as Record<string, unknown>;

  assert.equal(sha256File("distributions/7735hs-lineageos24/profile.json"), SONZAI_ONTOLOGY_PROVENANCE.generatedJsonSha256.profileJson);
  assert.equal(sha256File("distributions/7735hs-lineageos24/hardware-7735hs.json"), SONZAI_ONTOLOGY_PROVENANCE.generatedJsonSha256.hardwareJson);

  assert.equal(OTEHON_ORACLE_BASELINE.runtimeFallbackAllowed, false);
  const { runtimeFallbackAllowed: _rtFallback, ...expectedProfileOracle } = OTEHON_ORACLE_BASELINE;
  assert.deepEqual(profileJson.otehonOracle, expectedProfileOracle);
  assert.deepEqual(
    profileJson.cuttlefishCompatSurfaces,
    CUTTLEFISH_COMPAT_LAYERS.map(({ order: _order, ...layer }) => layer),
  );
  assert.equal(
    (profileJson.physicalReferenceMachine as { physicalScorePct: number }).physicalScorePct,
    0,
  );
  assert.equal(
    (profileJson.invariants as { noAospRuntimeFallback: boolean }).noAospRuntimeFallback,
    true,
  );
  assert.equal(
    (profileJson.scorecardV1 as { rows: Array<{ id: string }> }).rows.length,
    SCORECARD_V1_SUMMARY.requiredRowCount,
  );
  assert.deepEqual(
    (profileJson.scorecardV1 as { rows: Array<{ id: string }> }).rows.map((r) => r.id),
    SCORECARD_V1_SUMMARY.rowIds,
  );
  assert.equal((hardwareJson.identity as { smbiosUuid: string }).smbiosUuid, REFERENCE_HARDWARE_7735HS.smbiosUuid);
  assert.equal((hardwareJson.storage as { diskBytes: number }).diskBytes, REFERENCE_HARDWARE_7735HS.diskBytes);
  assert.equal(
    (hardwareJson.gpu as { yellowCarpFirmwareBlobCount: number }).yellowCarpFirmwareBlobCount,
    bundle.hardwareProfile.gpu.yellowCarpFirmwareBlobCount,
  );
});

test("OaC-driven 36 LineageOS 24 verification surfaces match build-7735hs-p5-manifest.mts and run-7735hs-p5-readiness-suite.mts 1-to-1", () => {
  assert.equal(LINEAGE24_SURFACES.length, 36);
  assert.deepEqual(LINEAGE24_SURFACE_COUNTS, {
    total: 36,
    implementedInOracleOrQemu: 31,
    remainingPreHardwareEngineeringGap: 0,
    requiresPhysical7735hsOrThirdPartyReadback: 5,
  });

  assert.equal(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.length, LINEAGE24_SURFACES.length);

  for (let i = 0; i < LINEAGE24_SURFACES.length; i++) {
    const s = LINEAGE24_SURFACES[i];
    const m = CANONICAL_LINEAGE24_VERIFICATION_SURFACES[i];
    const cls = CANONICAL_LINEAGE24_SURFACE_CLASSIFICATIONS[s.id];

    assert.equal(s.id, m.id);
    assert.equal(s.layer, m.layer);
    assert.equal(s.parentSurfaceId, m.parentSurfaceId);
    assert.equal(s.title, m.title);
    assert.equal(s.otehonOracleRef, m.otehonOracleRef);
    assert.equal(s.oracleVectorFamily, m.oracleVectorFamily);
    assert.deepEqual([...s.mappedScorecardRows], m.mappedScorecardRows);
    assert.equal(s.status, m.status);
    assert.equal(s.physicalScorePct, 0);
    assert.equal(s.requiresOwnerPhysicalGate, true);

    assert.ok(cls, `Missing classification rule in readiness suite for ${s.id}`);
    assert.equal(s.category, cls.category);
    assert.deepEqual([...s.evidenceGates], cls.evidenceGates);
    assert.equal(s.rationale, cls.rationale);
  }
});

test("OaC-driven 11-Gate (A-K) registry and 21 child receipts match readiness suite and committed evidence receipt", () => {
  assert.equal(P5_READINESS_GATES.length, 11);
  assert.equal(P5_GATE_ACTIONS.length, 12);
  assert.equal(EXPECTED_CHILD_RECEIPT_COUNT, 21);

  const compositeReceipt = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "docs/evidence/7735hs-p5-readiness-20261216.json"), "utf8"),
  ) as ReadinessSuiteOutput;

  assert.equal(
    compositeReceipt.sourceBindings.profileSha256,
    sha256File("distributions/7735hs-lineageos24/profile.json"),
  );
  assert.equal(
    compositeReceipt.sourceBindings.hardwareSha256,
    sha256File("distributions/7735hs-lineageos24/hardware-7735hs.json"),
  );

  const receiptChildKeys = new Set(Object.keys(compositeReceipt.childReceipts));
  const receiptGateKeys = new Set(Object.keys(compositeReceipt.gates));

  let childKeyCount = 0;
  for (const gate of P5_READINESS_GATES) {
    assert.ok(receiptGateKeys.has(gate.gateKey), `Committed receipt missing gate ${gate.gateKey}`);
    for (const childKey of gate.childReceiptKeys) {
      assert.ok(receiptChildKeys.has(childKey), `Committed receipt missing childReceipt ${childKey}`);
      const child = compositeReceipt.childReceipts[childKey as keyof typeof compositeReceipt.childReceipts];
      assert.equal(child.gate, gate.gate);
      assert.equal(child.receiptCidType, gate.expectedReceiptCidType);
      assert.ok(
        gate.evidenceLevels.includes(child.evidenceLevel),
        `Gate ${gate.gate} unexpected evidenceLevel ${child.evidenceLevel}`,
      );
      childKeyCount++;
    }
    if (gate.committedEvidencePath) {
      assert.match(sha256File(gate.committedEvidencePath), /^[0-9a-f]{64}$/);
    }
    assert.ok(gate.negativeFailureCodes.length > 0);
    assert.equal(gate.physicalScorePct, 0);
    assert.equal(gate.strictHardwareVerified, false);
    assert.equal(gate.requiresOwnerPhysicalGate, true);
  }
  assert.equal(childKeyCount, 21);
});

test("OaC-driven Rule (1)/(8) Comet Q 7735HS inventory pre-flight contract matches committed evidence receipt", () => {
  assert.equal(PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS.length, 1);
  const pf = PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS[0];
  assert.equal(pf.preflightId, "7735hs-cometq-inventory");
  assert.equal(pf.expectedAbi, "x86_64");
  assert.equal(pf.failClosedStatus, "blocked-unverified-inventory");
  assert.equal(pf.zeroNvmeWrites, true);
  assert.equal(pf.zeroOsFlashing, true);
  assert.equal(pf.physicalScorePct, 0);
  assert.equal(pf.strictHardwareVerified, false);
  assert.equal(pf.requiresOwnerPhysicalGate, true);
  assert.match(sha256File(pf.committedEvidencePath), /^[0-9a-f]{64}$/);

  const preflightReceipt = JSON.parse(
    readFileSync(resolve(REPO_ROOT, pf.committedEvidencePath), "utf8"),
  ) as {
    receiptCidType: string;
    admissibleForPhysicalFlash: boolean;
    status: string;
    zeroNvmeWritesConfirmed: boolean;
    zeroOsFlashingConfirmed: boolean;
    zeroSecretReadsConfirmed: boolean;
    zeroPrivateKeyMaterialConfirmed: boolean;
    physicalScorePct: number;
    strictHardwareVerified: boolean;
    requiresOwnerPhysicalGate: boolean;
  };
  assert.equal(preflightReceipt.receiptCidType, pf.expectedReceiptCidType);
  assert.equal(preflightReceipt.admissibleForPhysicalFlash, false);
  assert.equal(preflightReceipt.status, "blocked-unverified-inventory");
  assert.equal(preflightReceipt.zeroNvmeWritesConfirmed, true);
  assert.equal(preflightReceipt.zeroOsFlashingConfirmed, true);
  assert.equal(preflightReceipt.zeroSecretReadsConfirmed, true);
  assert.equal(preflightReceipt.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(preflightReceipt.physicalScorePct, 0);
  assert.equal(preflightReceipt.strictHardwareVerified, false);
  assert.equal(preflightReceipt.requiresOwnerPhysicalGate, true);
});

test("OaC-driven AOSP compat profile.kotoba parses cleanly as L0 pure S-form and matches anchor invariants", () => {
  const rawProfile = readFileSync(resolve(REPO_ROOT, AOSP_COMPAT_PROFILE_ANCHOR.profilePath), "utf8");
  const forms = parsePureKotobaSource(rawProfile, AOSP_COMPAT_PROFILE_ANCHOR.profilePath);
  assert.equal(forms.length, 1);

  const charter = validateProfileCharter(REPO_ROOT);
  assert.equal(charter.passed, true);
  assert.equal(charter.pureKotobaSForm, true);
  assert.equal(charter.otehonFallbackForbidden, true);
  assert.equal(charter.linuxVmPremiseForbidden, true);
  assert.equal(charter.qemuConflationForbidden, true);
  assert.equal(charter.pinnedBaselineCommit, AOSP_COMPAT_PROFILE_ANCHOR.manifestCommit);
  assert.equal(charter.pinnedProjectCount, AOSP_COMPAT_PROFILE_ANCHOR.projectCount);
});

test("OaC-driven KOTOBA-296 ceiling, 512e sector, and ADR-0011 Android VM invariants fail closed", () => {
  assert.equal(KOTOBA_296_INVARIANTS.physicalScorePct, 0);
  assert.equal(KOTOBA_296_INVARIANTS.strictHardwareVerified, false);
  assert.equal(KOTOBA_296_INVARIANTS.requiresOwnerPhysicalGate, true);

  assert.throws(
    () =>
      assertStrictPreHardwarePhysicalGate(
        {
          evidenceLevel: "qemu",
          physicalScorePct: 1,
          strictHardwareVerified: false,
          physicalAcceptanceClaimed: false,
          requiresOwnerPhysicalGate: true,
        },
        "sonzai-oac-driven-ceiling-check",
      ),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  assert.throws(
    () => assertStrict512eSectorSize(4096, "sonzai-oac-driven-512e-check"),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_SECTOR_SIZE_NOT_512E",
  );

  assert.throws(
    () => assertStrictAndroidVmKind("awai-vm-linux", true, "sonzai-oac-driven-vm-check"),
    (err: unknown) => err instanceof P5ReadinessSuiteError && err.code === "ERR_RETIRED_LINUX_VM_PREMISE",
  );
});
