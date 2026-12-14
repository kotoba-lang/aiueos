import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  AVB_FLAGS_VERIFICATION_DISABLED,
  AVB_VBMETA_HEADER_SIZE,
  GREEN_CROSS_GRANT_LAYERS,
  RECEIPT_CID_TYPE,
  RECEIPT_SCHEMA,
  SecureBootAvbError,
  assertNoPhysicalPromotion,
  assertNoSecretMaterialInReceipt,
  buildSignedAvbVbmetaImage,
  buildSyntheticEfiBootloaderImage,
  createEfiAuthenticodeManifest,
  createSignedKeyEndorsement,
  evaluateFiveWayGreenCrossGate,
  generateEphemeralVerificationKeyring,
  markBootSuccessful,
  parseSecureBootAvbCliArgs,
  recordFailedBootAttempt,
  run7735hsSecureBootAvbVerification,
  sealAwaiAbMetadata,
  sealAwaiBootState,
  selectActiveSlotFromMetadata,
  toPublicKeySummary,
  verifyAwaiAbMetadataCrc,
  verifyAwaiBootStateSeal,
  verifySecureBootAvbReceipt,
  verifySignedAvbVbmetaImage,
  verifyUefiSecureBootChain,
  type GreenCrossGrantLayer,
  type SecureBootAvbReceiptOutput,
} from "./verify-7735hs-secure-boot-avb.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const TOOL_PATH = resolve(REPO_ROOT, "tools/verify-7735hs-secure-boot-avb.mts");
const EVIDENCE_PATH = resolve(REPO_ROOT, "docs/evidence/7735hs-secureboot-avb2-20261215.json");

test("full 7735HS Secure Boot + AVB 2.0 + Green-Cross verification produces verifiable DAG-CBOR CIDv1 receipt with physicalScorePct=0", () => {
  const keyring = generateEphemeralVerificationKeyring();
  const receiptA = run7735hsSecureBootAvbVerification({ repoRoot: REPO_ROOT, keyring });
  const receiptB = run7735hsSecureBootAvbVerification({ repoRoot: REPO_ROOT, keyring });

  assert.equal(receiptA.schema, RECEIPT_SCHEMA);
  assert.equal(receiptA.receiptCidType, RECEIPT_CID_TYPE);
  assert.match(receiptA.receiptCid, /^b[a-z2-7]{50,}$/);
  assert.equal(receiptA.receiptCid, receiptB.receiptCid);
  assert.equal(receiptA.dagCborSha256, receiptB.dagCborSha256);

  // KOTOBA-296 anti-conflation invariants
  assert.equal(receiptA.evidenceLevel, "crypto-sim");
  assert.equal(receiptA.physicalScorePct, 0);
  assert.equal(receiptA.strictHardwareVerified, false);
  assert.equal(receiptA.physicalAcceptanceClaimed, false);
  assert.equal(receiptA.requiresOwnerPhysicalGate, true);
  assert.equal(receiptA.vmKind, "awai-vm-android");
  assert.equal(receiptA.noAospRuntimeFallback, true);
  assert.equal(receiptA.runtimeFallbackToLineageOs, false);
  assert.equal(receiptA.noLinuxVmPremise, true);

  // Summary & zero secret material assertions
  assert.equal(receiptA.summary.allPositiveControlsPassed, true);
  assert.equal(receiptA.summary.allNegativeControlsPassed, true);
  assert.equal(receiptA.summary.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(receiptA.summary.totalChecksPassed, receiptA.summary.totalChecks);
  assert.doesNotMatch(JSON.stringify(receiptA), /PRIVATE KEY/i);

  // Round-trip CIDv1 + cross-binding verification
  const verified = verifySecureBootAvbReceipt(receiptA, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receiptA.receiptCid);

  // Post-seal tamper detection
  const tampered: SecureBootAvbReceiptOutput = {
    ...receiptA,
    note: `${receiptA.note} [tampered]`,
  };
  assert.throws(
    () => verifySecureBootAvbReceipt(tampered, { repoRoot: REPO_ROOT }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("UEFI Secure Boot 4-tier trust chain verifies PE32+/EFI & ELF64 and fails closed on dbx, unsigned, rogue KEK, missing PK/db-v2, and tamper", () => {
  const kr = generateEphemeralVerificationKeyring();
  const pkEnd = createSignedKeyEndorsement(kr.pkV1, "PK-v1", kr.pkV1, "PK-v1");
  const kekEnd = createSignedKeyEndorsement(kr.kekV1, "KEK-v1", kr.pkV1, "PK-v1");
  const db1End = createSignedKeyEndorsement(kr.dbV1, "db-v1", kr.kekV1, "KEK-v1");
  const db2End = createSignedKeyEndorsement(kr.dbV2, "db-v2", kr.kekV1, "KEK-v1");
  const validEndorsements = {
    "PK-v1": pkEnd,
    "KEK-v1": kekEnd,
    "db-v1": db1End,
    "db-v2": db2End,
  };

  const peImage = buildSyntheticEfiBootloaderImage("PE32+/EFI", "unit-pe-efi");
  const elfImage = buildSyntheticEfiBootloaderImage("ELF64", "unit-elf64");
  const peManifest = createEfiAuthenticodeManifest(peImage, "\\EFI\\BOOT\\BOOTX64.EFI", kr.dbV2, "db-v2");
  const elfManifest = createEfiAuthenticodeManifest(elfImage, "\\EFI\\AIUEOS\\STAGE1.ELF", kr.dbV1, "db-v1");

  const okPe = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: peManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(okPe.ok, true);

  const okElf = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: elfImage,
      authenticodeManifest: elfManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(okElf.ok, true);

  // Revoked dbx image digest
  const dbxImageRes = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [peManifest.imageSha256],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: peManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(dbxImageRes.ok, false);
  assert.equal(dbxImageRes.errorCode, "ERR_SB_DBX_REVOKED");

  // Unsigned EFI payload
  const unsignedRes = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: { ...peManifest, signatureBase64: "" },
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(unsignedRes.ok, false);
  assert.equal(unsignedRes.errorCode, "ERR_SB_UNSIGNED_EFI_PAYLOAD");

  // Untrusted KEK signer
  const rogueKekEnd = createSignedKeyEndorsement(kr.rogueKek, "KEK-v1", kr.rogueKek, "PK-v1");
  const rogueKekRes = verifyUefiSecureBootChain(
    {
      endorsements: { ...validEndorsements, "KEK-v1": rogueKekEnd },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: peManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(rogueKekRes.ok, false);
  assert.equal(rogueKekRes.errorCode, "ERR_SB_UNTRUSTED_KEK_SIGNER");

  // Missing PK-v1 and missing db-v2
  const missingPkRes = verifyUefiSecureBootChain(
    {
      endorsements: { "KEK-v1": kekEnd, "db-v1": db1End, "db-v2": db2End },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: peManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(missingPkRes.ok, false);
  assert.equal(missingPkRes.errorCode, "ERR_SB_MISSING_KEY_TIER");

  const missingDb2Res = verifyUefiSecureBootChain(
    {
      endorsements: { "PK-v1": pkEnd, "KEK-v1": kekEnd, "db-v1": db1End },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: peImage,
      authenticodeManifest: peManifest,
    },
    kr.pkV1.spkiSha256,
  );
  assert.equal(missingDb2Res.ok, false);
  assert.equal(missingDb2Res.errorCode, "ERR_SB_MISSING_KEY_TIER");
});

test("AVB 2.0 vbmeta_a/b and A/B slot failover state machine enforce 3->2->1->0 failover, anti-rollback, and digest/seal integrity", () => {
  const kr = generateEphemeralVerificationKeyring();
  const avbPub = toPublicKeySummary(kr.avbRootKey);
  const bootA = Buffer.from("BOOT-A-KERNEL-IMAGE", "utf8");
  const vendorBootA = Buffer.from("VENDOR-BOOT-A-IMAGE", "utf8");
  const bootB = Buffer.from("BOOT-B-KERNEL-IMAGE", "utf8");
  const vendorBootB = Buffer.from("VENDOR-BOOT-B-IMAGE", "utf8");

  const vbmA = buildSignedAvbVbmetaImage({
    slot: "a",
    rollbackIndex: 10n,
    signingKey: kr.avbRootKey,
    partitions: [
      { partitionName: "boot_a", imageBytes: bootA, salt: Buffer.from("salt-ba", "utf8") },
      { partitionName: "vendor_boot_a", imageBytes: vendorBootA, salt: Buffer.from("salt-vba", "utf8") },
    ],
  });
  const vbmB = buildSignedAvbVbmetaImage({
    slot: "b",
    rollbackIndex: 11n,
    signingKey: kr.avbRootKey,
    partitions: [
      { partitionName: "boot_b", imageBytes: bootB, salt: Buffer.from("salt-bb", "utf8") },
      { partitionName: "vendor_boot_b", imageBytes: vendorBootB, salt: Buffer.from("salt-vbb", "utf8") },
    ],
  });

  // Positive verification
  const resA = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmA.vbmetaBytes,
    storedRollbackIndex: 10n,
    trustedAvbKey: avbPub,
    partitionImages: { boot_a: bootA, vendor_boot_a: vendorBootA },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });
  assert.equal(resA.ok, true);

  // Rollback downgrade rejected (10 < 11)
  const downgrade = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmA.vbmetaBytes,
    storedRollbackIndex: 11n,
    trustedAvbKey: avbPub,
    partitionImages: { boot_a: bootA, vendor_boot_a: vendorBootA },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });
  assert.equal(downgrade.ok, false);
  if (!downgrade.ok) assert.equal(downgrade.errorCode, "ERR_AVB_ROLLBACK_DOWNGRADE");

  // Tampered boot_a digest rejected
  const tamperedBootA = Buffer.from(bootA);
  tamperedBootA[0] ^= 0xaa;
  const tampered = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmA.vbmetaBytes,
    storedRollbackIndex: 10n,
    trustedAvbKey: avbPub,
    partitionImages: { boot_a: tamperedBootA, vendor_boot_a: vendorBootA },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.errorCode, "ERR_AVB_PARTITION_DIGEST_MISMATCH");

  // Forged RSA-2048 signature rejected
  const forgedVbm = new Uint8Array(vbmB.vbmetaBytes);
  forgedVbm[AVB_VBMETA_HEADER_SIZE + 40] ^= 0xff;
  const forged = verifySignedAvbVbmetaImage({
    slot: "b",
    vbmetaBytes: forgedVbm,
    storedRollbackIndex: 10n,
    trustedAvbKey: avbPub,
    partitionImages: { boot_b: bootB, vendor_boot_b: vendorBootB },
    expectedPartitions: ["boot_b", "vendor_boot_b"],
  });
  assert.equal(forged.ok, false);
  if (!forged.ok) assert.equal(forged.errorCode, "ERR_AVB_INVALID_SIGNATURE");

  // Verification-disabled flag rejected
  const disabledVbm = buildSignedAvbVbmetaImage({
    slot: "b",
    rollbackIndex: 12n,
    flags: AVB_FLAGS_VERIFICATION_DISABLED,
    signingKey: kr.avbRootKey,
    partitions: [
      { partitionName: "boot_b", imageBytes: bootB, salt: Buffer.from("salt-bb", "utf8") },
      { partitionName: "vendor_boot_b", imageBytes: vendorBootB, salt: Buffer.from("salt-vbb", "utf8") },
    ],
  });
  const disabledRes = verifySignedAvbVbmetaImage({
    slot: "b",
    vbmetaBytes: disabledVbm.vbmetaBytes,
    storedRollbackIndex: 10n,
    trustedAvbKey: avbPub,
    partitionImages: { boot_b: bootB, vendor_boot_b: vendorBootB },
    expectedPartitions: ["boot_b", "vendor_boot_b"],
  });
  assert.equal(disabledRes.ok, false);
  if (!disabledRes.ok) assert.equal(disabledRes.errorCode, "ERR_AVB_VERIFICATION_DISABLED");

  // Deterministic A/B failover state machine: 3 -> 2 -> 1 -> 0 -> atomic failover to b -> mark_boot_successful
  let meta = sealAwaiAbMetadata("47EDFB22-F1C0-4778-B6B1-D4516686B12F", [
    { slot: "a", priority: 15, triesRemaining: 3, successfulBoot: false, verityCorrupted: false },
    { slot: "b", priority: 14, triesRemaining: 3, successfulBoot: true, verityCorrupted: false },
  ]);
  assert.equal(verifyAwaiAbMetadataCrc(meta), true);

  for (const expectedAfter of [2, 1, 0]) {
    const sel = selectActiveSlotFromMetadata(meta);
    assert.equal(sel.ok, true);
    if (sel.ok) {
      assert.equal(sel.selectedSlot, "a");
      assert.equal(sel.fallbackTriggered, false);
    }
    meta = recordFailedBootAttempt(meta, "a");
    assert.equal(meta.slots[0].triesRemaining, expectedAfter);
  }

  const failover = selectActiveSlotFromMetadata(meta);
  assert.equal(failover.ok, true);
  if (failover.ok) {
    assert.equal(failover.selectedSlot, "b");
    assert.equal(failover.fallbackTriggered, true);
  }

  meta = markBootSuccessful(meta, "b");
  assert.equal(meta.slots[1].successfulBoot, true);
  assert.equal(meta.slots[1].priority, 15);
  assert.equal(meta.slots[0].priority, 0);

  // Corrupted awai_ab_metadata CRC32 rejected
  const corruptMeta = { ...meta, slots: [{ ...meta.slots[0], priority: 99 }, meta.slots[1]] as typeof meta.slots };
  assert.equal(verifyAwaiAbMetadataCrc(corruptMeta), false);
  const corruptSel = selectActiveSlotFromMetadata(corruptMeta);
  assert.equal(corruptSel.ok, false);
  if (!corruptSel.ok) assert.equal(corruptSel.errorCode, "ERR_AB_METADATA_CRC_MISMATCH");

  // Ed25519 awai_boot_state seal verification & tamper detection
  const bootState = sealAwaiBootState(
    {
      schema: "aiueos.awai-boot-state.v1",
      partitionName: "awai_boot_state",
      partitionGuid: "309E3A64-635C-4E0B-A1E6-B80F0783EE0C",
      activeSlot: "b",
      storedRollbackIndex: "11",
      bootAttempts: 4,
      failoverCount: 1,
      lastVerifiedVbmetaDigest: vbmB.vbmetaSha256,
    },
    kr.bootStateSealKey,
  );
  assert.equal(
    verifyAwaiBootStateSeal(bootState, kr.bootStateSealKey.publicKey, kr.bootStateSealKey.spkiSha256),
    true,
  );
  assert.equal(
    verifyAwaiBootStateSeal(
      { ...bootState, storedRollbackIndex: "1" },
      kr.bootStateSealKey.publicKey,
      kr.bootStateSealKey.spkiSha256,
    ),
    false,
  );
});

test("ADR-0093 Credential Card & ADR-2608130100 Green-Cross gate enforce egress=off, 5-way grant intersection, and zero-secret receipts", () => {
  const action = "boot/verify-signed-images";
  const makeAll5 = (): Record<GreenCrossGrantLayer, ReadonlySet<string>> => ({
    hardwareProfilePolicy: new Set([action, "credential-card/export-private-key"]),
    uefiSecureBootPolicy: new Set([action, "credential-card/export-private-key"]),
    avbVerifiedBootPolicy: new Set([action, "credential-card/export-private-key"]),
    greenCrossEgressPolicy: new Set([action, "credential-card/export-private-key"]),
    kotobaGrantPolicy: new Set([action, "credential-card/export-private-key"]),
  });

  // Positive: egress=off + all 5 grant layers admit action
  const admitted = evaluateFiveWayGreenCrossGate({
    action,
    egress: "off",
    unreviewedFallbackAllowed: false,
    grants: makeAll5(),
  });
  assert.equal(admitted.ok, true);

  // Removing ANY single layer from the 5-way intersection must fail closed
  for (const layer of GREEN_CROSS_GRANT_LAYERS) {
    const partial = makeAll5();
    partial[layer] = new Set<string>();
    const denied = evaluateFiveWayGreenCrossGate({
      action,
      egress: "off",
      unreviewedFallbackAllowed: false,
      grants: partial,
    });
    assert.equal(denied.ok, false);
    assert.equal(denied.errorCode, "ERR_GRANT_5WAY_INTERSECTION_DENY");
  }

  // Egress != "off" fails closed
  const egressOn = evaluateFiveWayGreenCrossGate({
    action,
    egress: "on",
    unreviewedFallbackAllowed: false,
    grants: makeAll5(),
  });
  assert.equal(egressOn.ok, false);
  assert.equal(egressOn.errorCode, "ERR_GREEN_CROSS_EGRESS_FORBIDDEN");

  // Unreviewed fallback fails closed
  const fallback = evaluateFiveWayGreenCrossGate({
    action,
    egress: "off",
    unreviewedFallbackAllowed: true,
    grants: makeAll5(),
  });
  assert.equal(fallback.ok, false);
  assert.equal(fallback.errorCode, "ERR_GREEN_CROSS_UNREVIEWED_FALLBACK");

  // Credential Card export ALWAYS denied even when present in all 5 sets
  const credExport = evaluateFiveWayGreenCrossGate({
    action: "credential-card/export-private-key",
    egress: "off",
    unreviewedFallbackAllowed: false,
    grants: makeAll5(),
  });
  assert.equal(credExport.ok, false);
  assert.equal(credExport.errorCode, "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN");

  // Zero-secret scanner rejects PEM private key headers, forbidden field names, and tokens
  assert.doesNotThrow(() => assertNoSecretMaterialInReceipt({ spkiSha256: "abc123", verified: true }));
  assert.throws(
    () =>
      assertNoSecretMaterialInReceipt({
        leaked: ["-----BEGIN", "RSA", "PRIVATE", "KEY-----"].join(" "),
      }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_ADR0093_SECRET_LEAK_DETECTED",
  );
  assert.throws(
    () => assertNoSecretMaterialInReceipt({ privateKey: "opaque-bytes" }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_ADR0093_SECRET_LEAK_DETECTED",
  );
  assert.throws(
    () => assertNoSecretMaterialInReceipt({ token: `sk-${"AbCdEfGhIjKlMnOpQrSt"}` }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_ADR0093_SECRET_LEAK_DETECTED",
  );
});

test("KOTOBA-296 anti-conflation & fail-closed CLI guards reject physical promotion, linux VM, egress=on, private key export, and physical hosts", () => {
  assert.throws(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "crypto-sim",
        physicalScorePct: 1,
        strictHardwareVerified: false,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assert.throws(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "crypto-sim",
        physicalScorePct: 0,
        strictHardwareVerified: true,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assert.throws(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "device",
        physicalScorePct: 0,
        strictHardwareVerified: false,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    (err: unknown) => err instanceof SecureBootAvbError && err.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const prohibitedCases: Array<{ args: string[]; expectedCode: string }> = [
    { args: ["--linux-vm"], expectedCode: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--vm-kind=awai-vm-linux"], expectedCode: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--allow-otehon-fallback"], expectedCode: "ERR_OTEHON_RUNTIME_FALLBACK" },
    { args: ["--skip-owner-physical-gate"], expectedCode: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--strict-hardware-verified"], expectedCode: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--physical-score-pct=5"], expectedCode: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--evidence-level=device"], expectedCode: "ERR_PHYSICAL_GATE_VIOLATION" },
    { args: ["--egress=on"], expectedCode: "ERR_GREEN_CROSS_EGRESS_FORBIDDEN" },
    { args: ["--allow-egress"], expectedCode: "ERR_GREEN_CROSS_EGRESS_FORBIDDEN" },
    { args: ["--export-private-key"], expectedCode: "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN" },
    { args: ["--out=7735hs-609d34.json"], expectedCode: "ERR_FORBIDDEN_PHYSICAL_HOST" },
    { args: ["--out=glkvm.local.json"], expectedCode: "ERR_FORBIDDEN_PHYSICAL_HOST" },
    { args: ["--unknown-flag"], expectedCode: "ERR_UNKNOWN_FLAG" },
  ];

  for (const tc of prohibitedCases) {
    assert.throws(
      () => parseSecureBootAvbCliArgs(tc.args),
      (err: unknown) => err instanceof SecureBootAvbError && err.code === tc.expectedCode,
      `Expected ${tc.expectedCode} for ${tc.args.join(" ")}`,
    );
  }
});

test("CLI subprocess E2E: --dry-run, --out + --verify round-trip, and fail-closed non-zero exit", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "aiueos-sb-avb-test-"));
  const outPath = join(tempDir, "receipt.json");
  try {
    // 1. --dry-run does not write --out file and emits clean JSON
    const dryStdout = execFileSync(process.execPath, [TOOL_PATH, "--dry-run", "--out", outPath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(existsSync(outPath), false);
    const dryParsed = JSON.parse(dryStdout) as SecureBootAvbReceiptOutput;
    assert.equal(dryParsed.physicalScorePct, 0);
    assert.equal(dryParsed.strictHardwareVerified, false);
    assert.equal(dryParsed.requiresOwnerPhysicalGate, true);
    assert.doesNotMatch(dryStdout, /PRIVATE KEY/i);

    // 2. --out writes file and --verify passes
    execFileSync(process.execPath, [TOOL_PATH, "--out", outPath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(existsSync(outPath), true);
    const verifyStdout = execFileSync(process.execPath, [TOOL_PATH, "--verify", outPath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    const verifyParsed = JSON.parse(verifyStdout) as { verified: boolean; receiptCid: string };
    assert.equal(verifyParsed.verified, true);
    assert.match(verifyParsed.receiptCid, /^b[a-z2-7]{50,}$/);

    // 3. Prohibited flag exits non-zero with structured JSON error
    let caught = false;
    try {
      execFileSync(process.execPath, [TOOL_PATH, "--egress=on"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      caught = true;
      const e = err as { status?: number; stderr?: string };
      assert.equal(e.status, 2);
      const errJson = JSON.parse(String(e.stderr)) as { ok: boolean; errorCode: string };
      assert.equal(errJson.ok, false);
      assert.equal(errJson.errorCode, "ERR_GREEN_CROSS_EGRESS_FORBIDDEN");
    }
    assert.equal(caught, true);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("committed evidence receipt docs/evidence/7735hs-secureboot-avb2-20261215.json passes CIDv1, KOTOBA-296, and ADR-0093 zero-secret checks", () => {
  assert.equal(existsSync(EVIDENCE_PATH), true, `Missing committed evidence receipt at ${EVIDENCE_PATH}`);
  const raw = readFileSync(EVIDENCE_PATH, "utf8");
  assert.doesNotMatch(raw, /PRIVATE KEY/i);
  assertNoSecretMaterialInReceipt(raw);

  const parsed = JSON.parse(raw) as SecureBootAvbReceiptOutput;
  assert.equal(parsed.physicalScorePct, 0);
  assert.equal(parsed.strictHardwareVerified, false);
  assert.equal(parsed.physicalAcceptanceClaimed, false);
  assert.equal(parsed.requiresOwnerPhysicalGate, true);
  assert.equal(parsed.evidenceLevel, "crypto-sim");
  assert.equal(parsed.uefiSecureBoot.verified, true);
  assert.equal(parsed.avb2AndAbFailover.verified, true);
  assert.equal(parsed.credentialCardAndGreenCross.verified, true);
  assert.equal(parsed.credentialCardAndGreenCross.egress, "off");
  assert.equal(parsed.summary.zeroPrivateKeyMaterialConfirmed, true);

  const verified = verifySecureBootAvbReceipt(parsed, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, parsed.receiptCid);
});
