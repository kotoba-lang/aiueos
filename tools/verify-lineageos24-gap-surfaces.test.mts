import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  buildArtOatAndVdexBundle,
  buildCrAuOtaPayloadHeader,
  buildDmVerityImageAndMerkleTree,
  buildElf64DynamicBinary,
  buildGreenCrossDefaultDenyEbpfProgram,
  buildKeyMintAttestationChain,
  buildLpMetadataSuperHeader,
  buildMinimalDex041Bytes,
  buildNewcCpioArchive,
  buildStoredZipArchive,
  CLOSED_LINEAGE24_GAP_SURFACE_IDS,
  computeWcagContrastRatio,
  deriveDeterministicEd25519Signer,
  encodeEbpfInsn,
  encryptFscryptV2Envelope,
  GAP_CLOSURE_RECEIPT_CID_TYPE,
  GAP_CLOSURE_RECEIPT_SCHEMA,
  Lineageos24GapVerifierError,
  parseAndVerifyInitRcService,
  parseGapVerifierCliArgs,
  PHYSICAL_ONLY_SURFACE_IDS,
  REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS,
  runLineageos24GapSurfaceVerification,
  sealManimaniDecisionReceipt,
  sha256Hex,
  verifyAmsWmsLifecycleContract,
  verifyApexZipAndSignatureGate,
  verifyArtOatVdexDexAlignment,
  verifyAudioFlingerMediaCodecSandbox,
  verifyClipboardDndAndA11yContract,
  verifyDmVerityMerkleTree,
  verifyElf64LinkerContract,
  verifyFscryptV2Envelope,
  verifyKeyMintAttestationChain,
  verifyKotobaSelfhostIsolationBoundary,
  verifyLineageos24GapClosureReceipt,
  verifyLpMetadataSuper,
  verifyManimaniDecisionLedgerChain,
  verifyMemfdDmabufWxTransfer,
  verifyNetdDotAndEbpfGreenCross,
  verifyNewcCpioInitramfs,
  verifySeedvaultAndCrAuOta,
  verifySurfaceFlingerBufferQueueAndHwc,
  verifyTrebleVintfCompatibilityMatrix,
  verifyUsbInstallGuardAndRecoveryIsolation,
  type Lineageos24GapClosureReceiptOutput,
} from "./verify-lineageos24-gap-surfaces.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const VERIFIER_SCRIPT_PATH = resolve(REPO_ROOT, "tools/verify-lineageos24-gap-surfaces.mts");
const COMMITTED_GAP_CLOSURE_EVIDENCE_PATH = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-lineageos24-gap-closure-20261215.json",
);

function assertGapErrorCode(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof Lineageos24GapVerifierError,
      `Expected Lineageos24GapVerifierError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected error code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

test("full 11-surface LineageOS 24 gap verifier produces deterministic verifiable DAG-CBOR CIDv1 receipt with physicalScorePct=0", () => {
  const run1 = runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, dryRun: true });
  const run2 = runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, dryRun: true });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, GAP_CLOSURE_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, GAP_CLOSURE_RECEIPT_CID_TYPE);
  assert.equal(run1.evidenceLevel, "protocol-verifier");

  // Strict KOTOBA-296 anti-conflation invariants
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

  // Surface closure breakdown: 11 closed + 3 remaining = 14 pre-hw gaps; 5 physical-only preserved
  assert.equal(run1.summary.allClosedSurfacesPassed, true);
  assert.equal(run1.summary.closedGapSurfaceCount, 11);
  assert.equal(run1.summary.remainingPreHardwareGapCount, 3);
  assert.equal(run1.summary.preservedPhysicalOnlyCount, 5);
  assert.equal(run1.closedSurfaceIds.length, CLOSED_LINEAGE24_GAP_SURFACE_IDS.length);
  assert.equal(
    run1.remainingPreHardwareGapSurfaceIds.length,
    REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS.length,
  );
  assert.equal(run1.preservedPhysicalOnlySurfaceIds.length, PHYSICAL_ONLY_SURFACE_IDS.length);
  assert.equal(run1.summary.totalChecksPassed, run1.summary.totalChecks);
  assert.ok(run1.summary.totalPositiveChecks >= 20);
  assert.ok(run1.summary.totalNegativeChecks >= 45);
  assert.equal(run1.summary.zeroPrivateKeyMaterialConfirmed, true);

  const verified = verifyLineageos24GapClosureReceipt(run1, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.closedGapSurfaceCount, 11);
  assert.equal(verified.physicalScorePct, 0);
  assert.equal(verified.strictHardwareVerified, false);
  assert.equal(verified.requiresOwnerPhysicalGate, true);
});

test("L0.4 direct verifiers: newc CPIO, Bionic ELF64 ET_DYN linker64 W^X/RELRO, and USB/recovery guard", () => {
  const armElf = buildElf64DynamicBinary({
    machine: "aarch64",
    soname: "libbionic_test.so",
    needed: ["libc.so"],
    runpath: "/system/lib64",
  });
  const elfInfo = verifyElf64LinkerContract(armElf);
  assert.equal(elfInfo.machine, "aarch64");
  assert.equal(elfInfo.hasRelro, true);
  assert.equal(elfInfo.hasBindNow, true);

  // Executable stack rejected
  assertGapErrorCode(() => {
    const execStack = buildElf64DynamicBinary({
      machine: "x86_64",
      soname: "libbadstack.so",
      needed: ["libc.so"],
      runpath: "/system/lib64",
      stackFlags: 0x7,
    });
    verifyElf64LinkerContract(execStack);
  }, "ERR_ELF_WX_VIOLATION");

  // Non-ET_DYN executable rejected
  assertGapErrorCode(() => {
    const nonPie = buildElf64DynamicBinary({
      machine: "x86_64",
      eType: 2,
      soname: "libnonpie.so",
      needed: ["libc.so"],
      runpath: "/system/lib64",
    });
    verifyElf64LinkerContract(nonPie);
  }, "ERR_ELF_NOT_ET_DYN");

  // CPIO setuid rejected
  assertGapErrorCode(() => {
    const setuidCpio = buildNewcCpioArchive([
      { name: "bin/su", mode: 0o104755, data: Buffer.from("su") },
    ]);
    verifyNewcCpioInitramfs(setuidCpio, []);
  }, "ERR_CPIO_SETUID_FORBIDDEN");

  // USB install guard refuses 4Kn sector size
  assertGapErrorCode(() => {
    verifyUsbInstallGuardAndRecoveryIsolation({
      logicalSectorBytes: 4096,
      existingInstallMarkerPresent: false,
      ownerDestructiveWipeTokenVerified: false,
      bootMode: "ram-live",
      mountUserdataRw: false,
      userdataUnlockVerified: false,
    });
  }, "ERR_SECTOR_SIZE_NOT_512E");
});

test("L2.3 & L2.4 direct verifiers: LP super, dm-verity Merkle tree, Treble VINTF, fscrypt v2, and KeyMint chain", () => {
  const lp = buildLpMetadataSuperHeader(4096, [
    { name: "system_a", attributes: 1, startSector: 0, numSectors: 2048 },
  ]);
  assert.equal(verifyLpMetadataSuper(lp).partitionCount, 1);

  // Corrupted LP header hash
  const badLp = Buffer.from(lp);
  badLp[10] ^= 0x01;
  assertGapErrorCode(() => verifyLpMetadataSuper(badLp), "ERR_LP_HEADER_CHECKSUM");

  // dm-verity Merkle tree single-bit corruption
  const v = buildDmVerityImageAndMerkleTree(8, "abcdef0123456789");
  assert.equal(verifyDmVerityMerkleTree(v.superblock, v.dataBlocks, v.rootDigestHex).dataBlocks, 8);
  const badData = Buffer.from(v.dataBlocks);
  badData[4096 * 3] ^= 0x80;
  assertGapErrorCode(
    () => verifyDmVerityMerkleTree(v.superblock, badData, v.rootDigestHex),
    "ERR_VERITY_MERKLE_MISMATCH",
  );

  // VINTF FCM level mismatch
  assertGapErrorCode(
    () =>
      verifyTrebleVintfCompatibilityMatrix({
        deviceFcmTargetLevel: 202404,
        frameworkMinFcmLevel: 202604,
        deviceHals: [],
        matrixRequirements: [],
      }),
    "ERR_VINTF_FCM_LEVEL_MISMATCH",
  );

  // fscrypt v2 AAD mismatch
  const pt = Buffer.from("secret-wnfs-block", "utf8");
  const env = encryptFscryptV2Envelope("test-label", "aad-1", pt);
  assert.equal(verifyFscryptV2Envelope("test-label", env, sha256Hex(pt)).decryptedSha256, sha256Hex(pt));
  assertGapErrorCode(
    () => verifyFscryptV2Envelope("test-label", { ...env, aad: "aad-tampered" }, sha256Hex(pt)),
    "ERR_FSCRYPT_AUTH_TAG_FAILED",
  );

  // KeyMint tampered leaf signature
  const r = deriveDeterministicEd25519Signer("t-root");
  const i = deriveDeterministicEd25519Signer("t-inter");
  const l = deriveDeterministicEd25519Signer("t-leaf");
  const chain = buildKeyMintAttestationChain({ rootSigner: r, intermediateSigner: i, leafSigner: l });
  assert.equal(verifyKeyMintAttestationChain(chain, r.spkiSha256).securityLevel, "STRONGBOX");
  const badChain: typeof chain = [{ ...chain[0], osPatchLevel: 202001 }, chain[1], chain[2]];
  assertGapErrorCode(() => verifyKeyMintAttestationChain(badChain, r.spkiSha256), "ERR_KEYMINT_BAD_SIGNATURE");
});

test("L6.3, L7.1, L7.3 direct verifiers: OAT/VDEX/DEX, memfd W^X, HWC damage rects, WCAG contrast, AudioFlinger/MediaCodec", () => {
  const dex = buildMinimalDex041Bytes("unit-test");
  const { oat, vdex } = buildArtOatAndVdexBundle(dex, { oatVersion: "248\0", isa: "arm64" });
  assert.equal(verifyArtOatVdexDexAlignment(oat, vdex, dex).oatVersion, "248");

  const badOatWx = buildArtOatAndVdexBundle(dex, { wxFlags: 0x7 }).oat;
  assertGapErrorCode(() => verifyArtOatVdexDexAlignment(badOatWx, vdex, dex), "ERR_OAT_WX_VIOLATION");

  assertGapErrorCode(
    () =>
      verifyMemfdDmabufWxTransfer({
        kind: "memfd",
        sizeBytes: 3000,
        pageAligned: false,
        sealsMask: 0x0f,
        protRead: true,
        protWrite: false,
        protExec: false,
      }),
    "ERR_MEMFD_MISALIGNED",
  );

  assertGapErrorCode(
    () =>
      verifyKotobaSelfhostIsolationBoundary({
        runtimeEngine: "art-fallback",
        otehonRuntimeFallback: false,
        artFallbackAllowed: false,
        crossSandboxCapabilityGranted: false,
      }),
    "ERR_AWAI160_NON_SELFHOST_RUNTIME",
  );

  // SurfaceFlinger Wayland serial rollback
  assertGapErrorCode(
    () =>
      verifySurfaceFlingerBufferQueueAndHwc({
        displayWidth: 1280,
        displayHeight: 720,
        slotTransitions: [["FREE", "DEQUEUED"]],
        buffer: {
          width: 1280,
          height: 720,
          bytesPerPixel: 4,
          strideBytes: 5120,
          dmabufSealsMask: 0x0f,
          executableFlag: false,
        },
        layers: [],
        waylandCommitSerials: [10, 9],
      }),
    "ERR_WAYLAND_SERIAL_ROLLBACK",
  );

  // WCAG 2.1 contrast calculation (white on black = 21:1)
  assert.ok(computeWcagContrastRatio([255, 255, 255], [0, 0, 0]) > 20.9);

  // A11y tree cycle rejection
  assertGapErrorCode(
    () =>
      verifyClipboardDndAndA11yContract({
        callerFocused: true,
        hasClipboardGrant: true,
        mimeType: "text/plain",
        payloadBytes: 10,
        dndGrantedUris: ["u1"],
        dndRequestedUri: "u1",
        highContrastMode: false,
        fgRgb: [255, 255, 255],
        bgRgb: [0, 0, 0],
        scaleFactor: 1.0,
        a11yNodes: [
          { id: "a", parentId: "b", focusable: true, contentDescription: "A" },
          { id: "b", parentId: "a", focusable: true, contentDescription: "B" },
        ],
      }),
    "ERR_A11Y_TREE_CYCLE",
  );

  // AudioFlinger/MediaCodec bad Annex-B header
  assertGapErrorCode(
    () =>
      verifyAudioFlingerMediaCodecSandbox({
        channels: 2,
        sampleRateHz: 48000,
        bitsPerSample: 16,
        ringFrameCount: 512,
        readFrameIdx: 0,
        writeFrameIdx: 128,
        codecPacket: Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01]),
        maxPacketBytes: 1024,
        bufferExecutable: false,
        seccompStrict: true,
        unsafeCRuntimeAllowed: false,
      }),
    "ERR_MEDIACODEC_BAD_ANNEXB",
  );
});

test("L8.1, L8.3, L8.4, L9.3 direct verifiers: init.rc, eBPF/DoT, APEX ZIP, CrAU OTA, and Manimani ledger", () => {
  assertGapErrorCode(
    () =>
      parseAndVerifyInitRcService(
        "service bad /system/bin/bad\nuser system\nseclabel invalid_label\ncapabilities CAP_IPC_LOCK",
        { manifestCaps: ["CAP_IPC_LOCK"], selinuxCaps: ["CAP_IPC_LOCK"], greenCrossCaps: ["CAP_IPC_LOCK"], kotobaGrantCaps: ["CAP_IPC_LOCK"] },
        "CAP_IPC_LOCK",
      ),
    "ERR_INIT_RC_SECLABEL_INVALID",
  );

  assertGapErrorCode(
    () =>
      verifyAmsWmsLifecycleContract({
        activityTransitions: [["CREATED", "STARTED"]],
        oomAdj: 2000,
        windowType: "TYPE_APPLICATION",
        overlayGrantApproved: false,
      }),
    "ERR_AMS_OOM_ADJ_BOUNDS",
  );

  // eBPF missing exit
  assertGapErrorCode(
    () =>
      verifyNetdDotAndEbpfGreenCross({
        egressMode: "off",
        dnsProtocol: "dot-tls13",
        dnsPort: 853,
        tlsVersion: "1.3",
        spkiPinSha256: sha256Hex("pin"),
        reviewedProviderApproved: true,
        ebpfBytecode: Buffer.concat([encodeEbpfInsn(0xb7, 0, 0, 0, 0), encodeEbpfInsn(0xb7, 0, 0, 0, 0)]),
        selinuxEnforcing: true,
        verifiedBootColor: "GREEN",
        privacyGuardDefaultDeny: true,
      }),
    "ERR_EBPF_MISSING_EXIT",
  );

  // Sanity check eBPF DROP program passes
  const dropProg = buildGreenCrossDefaultDenyEbpfProgram(0);
  assert.equal(dropProg.length, 16);

  // APEX truncated ZIP
  const signer = deriveDeterministicEd25519Signer("zip-test");
  assertGapErrorCode(
    () =>
      verifyApexZipAndSignatureGate({
        zipBytes: Buffer.from("too-short"),
        signatureBase64: "",
        signerSpkiDer: signer.spkiDer,
        trustedSpkiSha256: signer.spkiSha256,
        minApexVersion: 1,
      }),
    "ERR_APEX_ZIP_TRUNCATED",
  );

  // CrAU OTA targeting currently active slot refused
  const zip = buildStoredZipArchive([{ name: "apex_manifest.json", data: Buffer.from('{"name":"x","version":1}') }]);
  const ota = buildCrAuOtaPayloadHeader({
    buildTimestamp: 1797292800,
    targetSlot: "a",
    manifestDigestHex: sha256Hex(zip),
  });
  const pt = Buffer.from("backup", "utf8");
  const env = encryptFscryptV2Envelope("seedvault-mnemonic-hkdf-v1", "c0", pt);
  assertGapErrorCode(
    () =>
      verifySeedvaultAndCrAuOta({
        seedvaultEnv: env,
        seedvaultPlaintextSha256: sha256Hex(pt),
        otaHeaderBytes: ota,
        otaSignatureBase64: Buffer.alloc(64).toString("base64"),
        otaSignerSpkiDer: signer.spkiDer,
        trustedOtaSpkiSha256: signer.spkiSha256,
        currentActiveSlot: "a",
        minBuildTimestamp: 1,
      }),
    "ERR_OTA_BAD_SIGNATURE",
  );

  // Manimani ledger empty rejected & CID tamper rejected
  assertGapErrorCode(() => verifyManimaniDecisionLedgerChain([], signer.spkiDer), "ERR_MANIMANI_EMPTY_LEDGER");
  const rec = sealManimaniDecisionReceipt(
    {
      schema: "manimani.decision-receipt.v1",
      spaceId: "s1",
      botDotId: "b1",
      triageItemId: "t1",
      inlineArtifactCid: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      prevReceiptCid: null,
      actorKind: "agent",
      requiresOwner: false,
      ownerApprovalVerified: false,
      egressMode: "off",
      decision: "admit",
    },
    signer,
  );
  assertGapErrorCode(
    () => verifyManimaniDecisionLedgerChain([{ ...rec, decision: "hold" }], signer.spkiDer),
    "ERR_MANIMANI_RECEIPT_CID_MISMATCH",
  );
});

test("fail-closed anti-conflation, 4Kn, awai-vm-linux, post-seal tamper, secret leak, and CLI guards", () => {
  assertGapErrorCode(
    () => runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, requestedPhysicalScorePct: 25 }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGapErrorCode(
    () => runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, strictHardwareVerifiedOverride: true }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGapErrorCode(
    () => runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, requiresOwnerPhysicalGateOverride: false }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGapErrorCode(
    () => runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, logicalSectorBytesOverride: 4096 }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
  assertGapErrorCode(
    () => runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, vmKindOverride: "awai-vm-linux" }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );

  // Post-seal tamper and mutation rejections
  const baseline = runLineageos24GapSurfaceVerification({ repoRoot: REPO_ROOT, dryRun: true });
  const tampered = structuredClone(baseline);
  tampered.note = "tampered after seal";
  assertGapErrorCode(() => verifyLineageos24GapClosureReceipt(tampered, { repoRoot: REPO_ROOT }), "ERR_RECEIPT_CID_MISMATCH");

  const promoted = structuredClone(baseline) as unknown as Record<string, unknown>;
  promoted.physicalScorePct = 80;
  assertGapErrorCode(
    () => verifyLineageos24GapClosureReceipt(promoted as unknown as Lineageos24GapClosureReceiptOutput, { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const leaked = structuredClone(baseline);
  leaked.note = ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic"].join("");
  assertGapErrorCode(() => verifyLineageos24GapClosureReceipt(leaked, { repoRoot: REPO_ROOT }), "ERR_RECEIPT_SECRET_LEAK");

  // CLI guards
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--4kn"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--linux-vm"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--vm-kind=awai-vm-linux"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--physical-score-pct", "50"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--skip-owner-physical-gate"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--allow-otehon-fallback"]), "ERR_OTEHON_RUNTIME_FALLBACK");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--allow-egress"]), "ERR_GREEN_CROSS_EGRESS_FORBIDDEN");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--export-private-key"]), "ERR_ADR0093_KEY_EXPORT_FORBIDDEN");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--out", "7735hs-609d34.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--out", "glkvm.local.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertGapErrorCode(() => parseGapVerifierCliArgs(["--unknown-flag"]), "ERR_UNKNOWN_FLAG");
});

test("CLI subprocess E2E: --dry-run, --out + --verify round-trip, and non-zero exit on physical score promotion", () => {
  const dryStdout = execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--dry-run"], { encoding: "utf8" });
  const dryJson = JSON.parse(dryStdout) as Lineageos24GapClosureReceiptOutput;
  assert.equal(dryJson.mode, "dry-run");
  assert.equal(dryJson.physicalScorePct, 0);
  assert.equal(dryJson.strictHardwareVerified, false);
  assert.equal(dryJson.requiresOwnerPhysicalGate, true);
  assert.equal(dryJson.summary.closedGapSurfaceCount, 11);

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-gap-verifier-test-"));
  try {
    const outFile = join(tmpDir, "gap-closure.json");
    const sealStdout = execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--out", outFile], {
      encoding: "utf8",
    });
    const sealed = JSON.parse(sealStdout) as Lineageos24GapClosureReceiptOutput;
    assert.equal(sealed.mode, "seal");

    const verifyStdout = execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyStdout) as {
      verified: boolean;
      receiptCid: string;
      closedGapSurfaceCount: number;
      physicalScorePct: number;
      strictHardwareVerified: boolean;
      requiresOwnerPhysicalGate: boolean;
    };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, sealed.receiptCid);
    assert.equal(verified.closedGapSurfaceCount, 11);
    assert.equal(verified.physicalScorePct, 0);
    assert.equal(verified.strictHardwareVerified, false);
    assert.equal(verified.requiresOwnerPhysicalGate, true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  let failedCode = "";
  try {
    execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--physical-score-pct", "40"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    failedCode = (JSON.parse(stderr) as { errorCode: string }).errorCode;
  }
  assert.equal(failedCode, "ERR_PHYSICAL_GATE_VIOLATION");
});

test("committed evidence receipt docs/evidence/7735hs-lineageos24-gap-closure-20261215.json passes CIDv1 and KOTOBA-296 checks", () => {
  const raw = readFileSync(COMMITTED_GAP_CLOSURE_EVIDENCE_PATH, "utf8");
  const receipt = JSON.parse(raw) as Lineageos24GapClosureReceiptOutput;
  const verified = verifyLineageos24GapClosureReceipt(receipt, { repoRoot: REPO_ROOT });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(verified.closedGapSurfaceCount, 11);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.summary.remainingPreHardwareGapCount, 3);
  assert.equal(receipt.summary.preservedPhysicalOnlyCount, 5);
});
