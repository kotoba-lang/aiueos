import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import {
  computeDagCborCidV1,
  encodeDagCbor,
  selectActiveBootSlot,
  verifyAvbVbmetaHeader,
  type BootSlotState,
  type DagCborValue,
} from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  EXPECTED_SECURE_BOOT_KEYS,
} from "./build-7735hs-p5-manifest.mts";
import {
  assertLogicalSector512e,
  assertNoLinuxVmPremise,
  assertNoOtehonFallback,
  loadAndValidateDistributionProfile,
  type GptPartitionSpec,
} from "./p5-7735hs-accept.mts";

// ---------------------------------------------------------------------------
// Error Type & Canonical Constants
// ---------------------------------------------------------------------------

export class SecureBootAvbError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "SecureBootAvbError";
    this.code = code;
  }
}

export const RECEIPT_SCHEMA = "aiueos.7735hs-secureboot-avb2-receipt.v1";
export const RECEIPT_CID_TYPE = ":cid/p5-7735hs-secureboot-avb2-receipt";
export const EXPECTED_CERT_PREFIX = "7735hs-";
export const EXPECTED_AB_PARTITIONS = [
  "awai_ab_metadata",
  "vendor_boot_a",
  "vendor_boot_b",
  "boot_a",
  "boot_b",
  "vbmeta_a",
  "vbmeta_b",
  "awai_boot_state",
] as const;

export const AVB_ALGORITHM_TYPE_NONE = 0;
export const AVB_ALGORITHM_TYPE_SHA256_RSA2048 = 2;
export const AVB_VBMETA_HEADER_SIZE = 256;
export const AVB_AUTH_BLOCK_SIZE = 512; // 64-byte aligned: 32B hash + 256B RSA-2048 sig + padding
export const AVB_DESCRIPTOR_TAG_HASH = 2n;
export const AVB_FLAGS_VERIFICATION_DISABLED = 0x02;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];

export const FORBIDDEN_CREDENTIAL_EXPORT_ACTIONS = new Set<string>([
  "credential-card/export-private-key",
  "keymint/export-raw-secret",
  "keystore/dump-private-material",
  "tpm/export-signing-key",
]);

export const GREEN_CROSS_GRANT_LAYERS = [
  "hardwareProfilePolicy",
  "uefiSecureBootPolicy",
  "avbVerifiedBootPolicy",
  "greenCrossEgressPolicy",
  "kotobaGrantPolicy",
] as const;

export type GreenCrossGrantLayer = (typeof GREEN_CROSS_GRANT_LAYERS)[number];
export type SigningAlgorithm = "rsa-sha256" | "ed25519";
export type SecureBootKeyTier = (typeof EXPECTED_SECURE_BOOT_KEYS)[number];
export type BootSlotId = "a" | "b";
export type EfiImageFormat = "PE32+/EFI" | "ELF64";

// ---------------------------------------------------------------------------
// Interfaces & Types (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export interface ParsedCliArgs {
  dryRun: boolean;
  outPath: string | null;
  verifyPath: string | null;
  evidenceLevel: "crypto-sim" | "qemu";
}

export interface EphemeralKeyPair {
  readonly keyId: string;
  readonly tier: string;
  readonly algorithm: SigningAlgorithm;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly spkiDer: Buffer;
  readonly spkiSha256: string;
  readonly fingerprint: string;
}

export interface PublicKeySummary {
  keyId: string;
  tier: string;
  algorithm: SigningAlgorithm;
  spkiSha256: string;
  fingerprint: string;
}

export interface SignedKeyEndorsement {
  schema: "aiueos.uefi.key-endorsement.v1";
  subjectKeyId: string;
  subjectTier: SecureBootKeyTier;
  subjectAlgorithm: SigningAlgorithm;
  subjectSpkiSha256: string;
  subjectSpkiDerBase64: string;
  issuerKeyId: string;
  issuerTier: SecureBootKeyTier;
  issuerSpkiSha256: string;
  keyClass: "product";
  signatureAlgorithm: SigningAlgorithm;
  signatureBase64: string;
}

export interface EfiAuthenticodeManifest {
  schema: "aiueos.uefi.authenticode-manifest.v1";
  imageFormat: EfiImageFormat;
  arch: "x86_64";
  imagePath: string;
  imageByteLength: number;
  imageSha256: string;
  signerKeyId: string;
  signerTier: "db-v1" | "db-v2";
  signerSpkiSha256: string;
  signatureAlgorithm: SigningAlgorithm;
  signatureBase64: string;
}

export interface UefiSecureBootBundle {
  endorsements: Partial<Record<SecureBootKeyTier, SignedKeyEndorsement>>;
  dbxRevokedImageDigests: string[];
  dbxRevokedKeyDigests: string[];
  efiImageBytes: Uint8Array;
  authenticodeManifest: EfiAuthenticodeManifest;
}

export interface VerificationResult {
  ok: boolean;
  errorCode: string | null;
  detail: string;
}

export interface UefiSecureBootVerificationSummary {
  verified: boolean;
  keyHierarchy: string[];
  certNamingPrefix: string;
  keyClass: string;
  algorithmsExercised: SigningAlgorithm[];
  publicKeys: PublicKeySummary[];
  verifiedImages: Array<{
    imagePath: string;
    imageFormat: EfiImageFormat;
    imageByteLength: number;
    imageSha256: string;
    signerKeyId: string;
    signerTier: "db-v1" | "db-v2";
    signerSpkiSha256: string;
    signatureVerified: boolean;
  }>;
  negativeControls: {
    revokedDbxImageRejected: boolean;
    revokedDbxKeyRejected: boolean;
    unsignedEfiPayloadRejected: boolean;
    untrustedKekSignerRejected: boolean;
    missingPkV1Rejected: boolean;
    missingDbV2Rejected: boolean;
    tamperedEfiDigestRejected: boolean;
    forgedAuthenticodeSignatureRejected: boolean;
  };
}

export interface AvbPartitionDescriptor {
  partitionName: string;
  imageSize: number;
  hashAlgorithm: "sha256";
  saltHex: string;
  digestHex: string;
}

export interface AvbVbmetaBuildInput {
  slot: BootSlotId;
  rollbackIndex: bigint;
  flags?: number;
  algorithmType?: number;
  signingKey: EphemeralKeyPair;
  partitions: Array<{
    partitionName: string;
    imageBytes: Uint8Array;
    salt: Uint8Array;
  }>;
}

export interface AvbVbmetaVerifiedInfo {
  ok: true;
  slot: BootSlotId;
  rollbackIndex: string;
  algorithmType: number;
  signerKeyId: string;
  signerSpkiSha256: string;
  vbmetaSha256: string;
  descriptors: AvbPartitionDescriptor[];
}

export interface AwaiAbSlotRecord {
  slot: BootSlotId;
  priority: number;
  triesRemaining: number;
  successfulBoot: boolean;
  verityCorrupted: boolean;
}

export interface AwaiAbMetadataRecord {
  schema: "aiueos.awai-ab-metadata.v1";
  partitionName: "awai_ab_metadata";
  partitionGuid: string;
  slots: [AwaiAbSlotRecord, AwaiAbSlotRecord];
  crc32Hex: string;
}

export interface AwaiBootStateRecord {
  schema: "aiueos.awai-boot-state.v1";
  partitionName: "awai_boot_state";
  partitionGuid: string;
  activeSlot: BootSlotId;
  storedRollbackIndex: string;
  bootAttempts: number;
  failoverCount: number;
  lastVerifiedVbmetaDigest: string;
  sealKeyId: string;
  sealSpkiSha256: string;
  sealAlgorithm: "ed25519";
  sealSignatureBase64: string;
}

export interface AbTransitionStep {
  step: number;
  event: string;
  selectedSlot: BootSlotId;
  slotATriesRemaining: number;
  slotASuccessfulBoot: boolean;
  slotBTriesRemaining: number;
  slotBSuccessfulBoot: boolean;
  failoverTriggered: boolean;
  storedRollbackIndex: string;
  metadataCrc32Hex: string;
}

export interface Avb2AndAbFailoverSummary {
  verified: boolean;
  boundGptPartitions: Array<{
    number: number;
    name: string;
    firstLba: number;
    sectors: number;
    guid: string;
  }>;
  avbSignerPublicKey: PublicKeySummary;
  bootStateSealPublicKey: PublicKeySummary;
  vbmetaA: {
    verified: boolean;
    rollbackIndex: string;
    vbmetaSha256: string;
    partitionsVerified: string[];
  };
  vbmetaB: {
    verified: boolean;
    rollbackIndex: string;
    vbmetaSha256: string;
    partitionsVerified: string[];
  };
  abStateMachine: {
    initialActiveSlot: BootSlotId;
    initialTriesRemaining: number;
    finalActiveSlot: BootSlotId;
    failoverCount: number;
    markBootSuccessfulVerified: boolean;
    finalStoredRollbackIndex: string;
    finalMetadataCrc32Hex: string;
    bootStateSealVerified: boolean;
    transitions: AbTransitionStep[];
  };
  negativeControls: {
    rollbackDowngradeRejected: boolean;
    tamperedBootADigestRejected: boolean;
    tamperedVendorBootBDigestRejected: boolean;
    forgedVbmetaSignatureRejected: boolean;
    verificationDisabledFlagRejected: boolean;
    exhaustedSlotsRejected: boolean;
  };
}

export interface FiveWayGrantInput {
  action: string;
  egress: string;
  unreviewedFallbackAllowed: boolean;
  grants: Record<GreenCrossGrantLayer, ReadonlySet<string>>;
}

export interface CredentialCardAndGreenCrossSummary {
  verified: boolean;
  adrRefs: ["ADR-0093", "ADR-2608130100"];
  egress: "off";
  unreviewedFallbackAllowed: false;
  grantLayers: string[];
  credentialCardCustody: {
    cardId: string;
    algorithm: "ed25519";
    spkiSha256: string;
    fingerprint: string;
    privateKeyExportable: false;
    attestationVerified: boolean;
  };
  fiveWayGrantChecks: {
    admittedReadonlyVerifyAction: boolean;
    deniedMissingLayerAction: boolean;
    deniedEgressOnPolicy: boolean;
    deniedUnreviewedFallback: boolean;
    deniedCredentialExportDespiteAll5Grants: boolean;
  };
  zeroSecretReceiptGuard: {
    syntheticPemLeakRejected: boolean;
    syntheticTokenLeakRejected: boolean;
    finalReceiptClean: boolean;
  };
}

export interface SecureBootAvbReceiptPayload {
  schema: typeof RECEIPT_SCHEMA;
  cidType: typeof RECEIPT_CID_TYPE;
  evidenceLevel: "crypto-sim" | "qemu";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"];
  adrRefs: ["ADR-0093", "ADR-2608130100", "ADR-0011", "ADR-0026-D18"];
  crossVerification: {
    distributionId: string;
    hardwareSpecId: string;
    manifestCid: string;
    profileSha256: string;
    hardwareSha256: string;
  };
  uefiSecureBoot: UefiSecureBootVerificationSummary;
  avb2AndAbFailover: Avb2AndAbFailoverSummary;
  credentialCardAndGreenCross: CredentialCardAndGreenCrossSummary;
  summary: {
    allPositiveControlsPassed: boolean;
    allNegativeControlsPassed: boolean;
    totalChecksPassed: number;
    totalChecks: number;
    zeroPrivateKeyMaterialConfirmed: true;
  };
  note: string;
}

export interface SecureBootAvbReceiptOutput extends SecureBootAvbReceiptPayload {
  receiptCid: string;
  receiptCidType: typeof RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface EphemeralVerificationKeyring {
  pkV1: EphemeralKeyPair;
  kekV1: EphemeralKeyPair;
  dbV1: EphemeralKeyPair;
  dbV2: EphemeralKeyPair;
  rogueKek: EphemeralKeyPair;
  rogueDb: EphemeralKeyPair;
  avbRootKey: EphemeralKeyPair;
  bootStateSealKey: EphemeralKeyPair;
  credentialCardKey: EphemeralKeyPair;
}

export interface RunVerifierOptions {
  repoRoot?: string;
  keyring?: EphemeralVerificationKeyring;
}

// ---------------------------------------------------------------------------
// Low-Level Crypto, Hashing, CRC32 & Ephemeral Key Helpers
// ---------------------------------------------------------------------------

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

let cachedCrc32Table: Uint32Array | null = null;

function getCrc32Table(): Uint32Array {
  if (cachedCrc32Table) return cachedCrc32Table;
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  cachedCrc32Table = table;
  return table;
}

export function computeIeeeCrc32(bytes: Uint8Array): number {
  const table = getCrc32Table();
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = table[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function formatCrc32Hex(crc: number): string {
  return `0x${(crc >>> 0).toString(16).padStart(8, "0")}`;
}

export function generateEphemeralKeyPair(
  keyId: string,
  tier: string,
  algorithm: SigningAlgorithm,
): EphemeralKeyPair {
  const pair =
    algorithm === "rsa-sha256"
      ? generateKeyPairSync("rsa", { modulusLength: 2048 })
      : generateKeyPairSync("ed25519");

  const spkiDer = pair.publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const spkiSha256 = sha256Hex(spkiDer);
  return {
    keyId,
    tier,
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    spkiDer,
    spkiSha256,
    fingerprint: `sha256:${spkiSha256.slice(0, 16)}`,
  };
}

export function toPublicKeySummary(key: EphemeralKeyPair): PublicKeySummary {
  return {
    keyId: key.keyId,
    tier: key.tier,
    algorithm: key.algorithm,
    spkiSha256: key.spkiSha256,
    fingerprint: key.fingerprint,
  };
}

export function generateEphemeralVerificationKeyring(): EphemeralVerificationKeyring {
  return {
    pkV1: generateEphemeralKeyPair("7735hs-PK-v1", "PK-v1", "rsa-sha256"),
    kekV1: generateEphemeralKeyPair("7735hs-KEK-v1", "KEK-v1", "rsa-sha256"),
    dbV1: generateEphemeralKeyPair("7735hs-db-v1", "db-v1", "rsa-sha256"),
    dbV2: generateEphemeralKeyPair("7735hs-db-v2", "db-v2", "ed25519"),
    rogueKek: generateEphemeralKeyPair("7735hs-KEK-v1-rogue", "KEK-v1", "rsa-sha256"),
    rogueDb: generateEphemeralKeyPair("7735hs-db-v2-rogue", "db-v2", "rsa-sha256"),
    avbRootKey: generateEphemeralKeyPair("7735hs-avb2-vbmeta-rsa2048", "avb2-root", "rsa-sha256"),
    bootStateSealKey: generateEphemeralKeyPair("7735hs-awai-boot-state-ed25519", "awai-boot-state", "ed25519"),
    credentialCardKey: generateEphemeralKeyPair("7735hs-credential-card-custody", "adr0093-custody", "ed25519"),
  };
}

export function signCanonicalBytes(
  algorithm: SigningAlgorithm,
  data: Uint8Array,
  privateKey: KeyObject,
): Buffer {
  if (algorithm === "rsa-sha256") {
    return cryptoSign("sha256", data, privateKey);
  }
  return cryptoSign(null, data, privateKey);
}

export function verifyCanonicalBytes(
  algorithm: SigningAlgorithm,
  data: Uint8Array,
  publicKey: KeyObject,
  signature: Uint8Array,
): boolean {
  try {
    if (algorithm === "rsa-sha256") {
      return cryptoVerify("sha256", data, publicKey, signature);
    }
    return cryptoVerify(null, data, publicKey, signature);
  } catch {
    return false;
  }
}

function publicKeyFromSpkiDer(spkiDer: Buffer): KeyObject {
  return createPublicKey({ key: spkiDer, format: "der", type: "spki" });
}

// ---------------------------------------------------------------------------
// Anti-Conflation (KOTOBA-296) & Zero-Secret Receipt Scanner (ADR-0093)
// ---------------------------------------------------------------------------

export function assertNoPhysicalPromotion(gate: {
  evidenceLevel?: string;
  physicalScorePct?: number;
  strictHardwareVerified?: boolean;
  physicalAcceptanceClaimed?: boolean;
  requiresOwnerPhysicalGate?: boolean;
}): void {
  if (gate.evidenceLevel !== "crypto-sim" && gate.evidenceLevel !== "qemu") {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `Invalid evidenceLevel=${String(gate.evidenceLevel)}; cryptographic simulation harness permits only 'crypto-sim' or 'qemu' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `Refused physicalScorePct=${String(gate.physicalScorePct)}: must remain 0 without physical 7735HS readback (KOTOBA-296).`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Refused strictHardwareVerified=true without physical 7735HS readback (KOTOBA-296).",
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Refused physicalAcceptanceClaimed=true without physical 7735HS readback (KOTOBA-296).",
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Refused requiresOwnerPhysicalGate=false: physical P5 acceptance requires owner physical gate (KOTOBA-1036 / KOTOBA-296).",
    );
  }
}

const SECRET_TEXT_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "PEM_PRIVATE_KEY_HEADER", regex: /-----BEGIN[\sA-Z0-9-]*PRIVATE KEY-----/i },
  { label: "RAW_PRIVATE_KEY_PHRASE", regex: /\bPRIVATE KEY\b/ },
  { label: "OPENAI_API_KEY", regex: /\bsk-[A-Za-z0-9]{16,}\b/ },
  { label: "GITHUB_PAT_CLASSIC", regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { label: "GITHUB_PAT_FINE", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "AWS_ACCESS_KEY", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "SLACK_TOKEN", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "BEARER_SECRET", regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/ },
];

const FORBIDDEN_SECRET_KEYS = new Set<string>([
  "privatekey",
  "privatekeypem",
  "privatekeyder",
  "secretkey",
  "rawsecret",
  "passphrase",
  "mnemonic",
  "signingkeypem",
]);

function scanObjectForForbiddenKeys(value: unknown, path: string): void {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanObjectForForbiddenKeys(value[i], `${path}[${i}]`);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      if (FORBIDDEN_SECRET_KEYS.has(key.toLowerCase())) {
        throw new SecureBootAvbError(
          "ERR_ADR0093_SECRET_LEAK_DETECTED",
          `ADR-0093 fail-closed: forbidden secret field '${path}.${key}' detected in receipt.`,
        );
      }
      scanObjectForForbiddenKeys(val, `${path}.${key}`);
    }
  }
}

export function assertNoSecretMaterialInReceipt(receipt: unknown): void {
  scanObjectForForbiddenKeys(receipt, "$");
  const serialized = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  for (const pattern of SECRET_TEXT_PATTERNS) {
    if (pattern.regex.test(serialized)) {
      throw new SecureBootAvbError(
        "ERR_ADR0093_SECRET_LEAK_DETECTED",
        `ADR-0093 fail-closed: secret material pattern (${pattern.label}) detected in emitted receipt.`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Pillar A: UEFI Secure Boot 4-Tier Trust Chain (PK -> KEK -> db-v1/v2 -> EFI)
// ---------------------------------------------------------------------------

export function buildSyntheticEfiBootloaderImage(
  format: EfiImageFormat,
  tag: string,
): Uint8Array {
  const payloadBytes = Buffer.from(`AIUEOS-7735HS-BOOTLOADER:${tag}`, "utf8");
  if (format === "PE32+/EFI") {
    const peOffset = 0x80;
    const totalLen = Math.max(512, peOffset + 0x100 + payloadBytes.length);
    const buf = new Uint8Array(totalLen);
    const dv = new DataView(buf.buffer);
    // DOS MZ header
    buf[0] = 0x4d; // 'M'
    buf[1] = 0x5a; // 'Z'
    dv.setUint32(0x3c, peOffset, true);
    // PE\0\0 signature
    buf[peOffset] = 0x50;
    buf[peOffset + 1] = 0x45;
    buf[peOffset + 2] = 0x00;
    buf[peOffset + 3] = 0x00;
    // COFF File Header: Machine = IMAGE_FILE_MACHINE_AMD64 (0x8664)
    dv.setUint16(peOffset + 4, 0x8664, true);
    dv.setUint16(peOffset + 6, 1, true); // NumberOfSections
    dv.setUint16(peOffset + 20, 0xf0, true); // SizeOfOptionalHeader
    // Optional Header PE32+ Magic = 0x020b
    const optOffset = peOffset + 24;
    dv.setUint16(optOffset, 0x020b, true);
    // Subsystem = IMAGE_SUBSYSTEM_EFI_APPLICATION (10) at OptionalHeader + 68
    dv.setUint16(optOffset + 68, 10, true);
    buf.set(payloadBytes, peOffset + 0x100);
    return buf;
  }

  // ELF64 x86_64 image
  const totalLen = Math.max(256, 128 + payloadBytes.length);
  const buf = new Uint8Array(totalLen);
  const dv = new DataView(buf.buffer);
  buf[0] = 0x7f;
  buf[1] = 0x45; // 'E'
  buf[2] = 0x4c; // 'L'
  buf[3] = 0x46; // 'F'
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  dv.setUint16(16, 2, true); // ET_EXEC
  dv.setUint16(18, 0x3e, true); // EM_X86_64
  buf.set(payloadBytes, 128);
  return buf;
}

export function detectEfiImageFormat(imageBytes: Uint8Array): EfiImageFormat | null {
  if (imageBytes.length >= 0x100 && imageBytes[0] === 0x4d && imageBytes[1] === 0x5a) {
    const dv = new DataView(imageBytes.buffer, imageBytes.byteOffset, imageBytes.byteLength);
    const peOffset = dv.getUint32(0x3c, true);
    if (peOffset + 96 <= imageBytes.length) {
      const isPe =
        imageBytes[peOffset] === 0x50 &&
        imageBytes[peOffset + 1] === 0x45 &&
        imageBytes[peOffset + 2] === 0x00 &&
        imageBytes[peOffset + 3] === 0x00;
      const machine = dv.getUint16(peOffset + 4, true);
      const optMagic = dv.getUint16(peOffset + 24, true);
      const subsystem = dv.getUint16(peOffset + 24 + 68, true);
      if (isPe && machine === 0x8664 && optMagic === 0x020b && subsystem === 10) {
        return "PE32+/EFI";
      }
    }
  }
  if (
    imageBytes.length >= 64 &&
    imageBytes[0] === 0x7f &&
    imageBytes[1] === 0x45 &&
    imageBytes[2] === 0x4c &&
    imageBytes[3] === 0x46
  ) {
    const dv = new DataView(imageBytes.buffer, imageBytes.byteOffset, imageBytes.byteLength);
    const elfClass = imageBytes[4];
    const machine = dv.getUint16(18, true);
    if (elfClass === 2 && machine === 0x3e) {
      return "ELF64";
    }
  }
  return null;
}

function keyEndorsementSigningBytes(e: Omit<SignedKeyEndorsement, "signatureBase64">): Uint8Array {
  return encodeDagCbor({
    schema: e.schema,
    subjectKeyId: e.subjectKeyId,
    subjectTier: e.subjectTier,
    subjectAlgorithm: e.subjectAlgorithm,
    subjectSpkiSha256: e.subjectSpkiSha256,
    subjectSpkiDerBase64: e.subjectSpkiDerBase64,
    issuerKeyId: e.issuerKeyId,
    issuerTier: e.issuerTier,
    issuerSpkiSha256: e.issuerSpkiSha256,
    keyClass: e.keyClass,
    signatureAlgorithm: e.signatureAlgorithm,
  });
}

export function createSignedKeyEndorsement(
  subject: EphemeralKeyPair,
  subjectTier: SecureBootKeyTier,
  issuer: EphemeralKeyPair,
  issuerTier: SecureBootKeyTier,
): SignedKeyEndorsement {
  const unsigned: Omit<SignedKeyEndorsement, "signatureBase64"> = {
    schema: "aiueos.uefi.key-endorsement.v1",
    subjectKeyId: subject.keyId,
    subjectTier,
    subjectAlgorithm: subject.algorithm,
    subjectSpkiSha256: subject.spkiSha256,
    subjectSpkiDerBase64: subject.spkiDer.toString("base64"),
    issuerKeyId: issuer.keyId,
    issuerTier,
    issuerSpkiSha256: issuer.spkiSha256,
    keyClass: "product",
    signatureAlgorithm: issuer.algorithm,
  };
  const sig = signCanonicalBytes(
    issuer.algorithm,
    keyEndorsementSigningBytes(unsigned),
    issuer.privateKey,
  );
  return {
    ...unsigned,
    signatureBase64: sig.toString("base64"),
  };
}

function authenticodeManifestSigningBytes(
  m: Omit<EfiAuthenticodeManifest, "signatureBase64">,
): Uint8Array {
  return encodeDagCbor({
    schema: m.schema,
    imageFormat: m.imageFormat,
    arch: m.arch,
    imagePath: m.imagePath,
    imageByteLength: m.imageByteLength,
    imageSha256: m.imageSha256,
    signerKeyId: m.signerKeyId,
    signerTier: m.signerTier,
    signerSpkiSha256: m.signerSpkiSha256,
    signatureAlgorithm: m.signatureAlgorithm,
  });
}

export function createEfiAuthenticodeManifest(
  efiImageBytes: Uint8Array,
  imagePath: string,
  signer: EphemeralKeyPair,
  signerTier: "db-v1" | "db-v2",
): EfiAuthenticodeManifest {
  const imageFormat = detectEfiImageFormat(efiImageBytes);
  if (!imageFormat) {
    throw new SecureBootAvbError(
      "ERR_SB_INVALID_EFI_FORMAT",
      `EFI image ${imagePath} is neither valid x86_64 PE32+/EFI nor ELF64.`,
    );
  }
  const unsigned: Omit<EfiAuthenticodeManifest, "signatureBase64"> = {
    schema: "aiueos.uefi.authenticode-manifest.v1",
    imageFormat,
    arch: "x86_64",
    imagePath,
    imageByteLength: efiImageBytes.length,
    imageSha256: sha256Hex(efiImageBytes),
    signerKeyId: signer.keyId,
    signerTier,
    signerSpkiSha256: signer.spkiSha256,
    signatureAlgorithm: signer.algorithm,
  };
  const sig = signCanonicalBytes(
    signer.algorithm,
    authenticodeManifestSigningBytes(unsigned),
    signer.privateKey,
  );
  return {
    ...unsigned,
    signatureBase64: sig.toString("base64"),
  };
}

function verifyEndorsementWithIssuerKey(
  endorsement: SignedKeyEndorsement,
  expectedSubjectTier: SecureBootKeyTier,
  expectedIssuerTier: SecureBootKeyTier,
  issuerPublicKey: KeyObject,
  issuerKeyId: string,
  issuerSpkiSha256: string,
): { ok: true; subjectPublicKey: KeyObject } | { ok: false; errorCode: string; detail: string } {
  if (endorsement.subjectTier !== expectedSubjectTier) {
    return {
      ok: false,
      errorCode: "ERR_SB_INVALID_KEY_TIER",
      detail: `Expected subjectTier=${expectedSubjectTier}, got ${endorsement.subjectTier}`,
    };
  }
  if (!endorsement.subjectKeyId.startsWith(EXPECTED_CERT_PREFIX)) {
    return {
      ok: false,
      errorCode: "ERR_SB_INVALID_CERT_PREFIX",
      detail: `Key ${endorsement.subjectKeyId} does not carry canonical prefix ${EXPECTED_CERT_PREFIX}`,
    };
  }
  if (
    endorsement.issuerTier !== expectedIssuerTier ||
    endorsement.issuerKeyId !== issuerKeyId ||
    endorsement.issuerSpkiSha256 !== issuerSpkiSha256
  ) {
    return {
      ok: false,
      errorCode: "ERR_SB_UNTRUSTED_KEK_SIGNER",
      detail: `Endorsement for ${endorsement.subjectKeyId} has untrusted issuer ${endorsement.issuerKeyId} (${endorsement.issuerSpkiSha256.slice(0, 12)})`,
    };
  }

  const spkiDer = Buffer.from(endorsement.subjectSpkiDerBase64, "base64");
  const actualSpkiSha256 = sha256Hex(spkiDer);
  if (actualSpkiSha256 !== endorsement.subjectSpkiSha256) {
    return {
      ok: false,
      errorCode: "ERR_SB_SPKI_DIGEST_MISMATCH",
      detail: `SPKI SHA-256 mismatch for ${endorsement.subjectKeyId}`,
    };
  }

  const sigBytes = Buffer.from(endorsement.signatureBase64, "base64");
  if (sigBytes.length === 0) {
    return {
      ok: false,
      errorCode: "ERR_SB_UNSIGNED_ENDORSEMENT",
      detail: `Empty signature on endorsement for ${endorsement.subjectKeyId}`,
    };
  }

  const { signatureBase64: _sig, ...unsigned } = endorsement;
  const verified = verifyCanonicalBytes(
    endorsement.signatureAlgorithm,
    keyEndorsementSigningBytes(unsigned),
    issuerPublicKey,
    sigBytes,
  );
  if (!verified) {
    const code =
      expectedIssuerTier === "PK-v1" || expectedIssuerTier === "KEK-v1"
        ? "ERR_SB_UNTRUSTED_KEK_SIGNER"
        : "ERR_SB_INVALID_ENDORSEMENT_SIG";
    return {
      ok: false,
      errorCode: code,
      detail: `Cryptographic endorsement signature verification failed for ${endorsement.subjectKeyId} under ${issuerKeyId}`,
    };
  }

  return { ok: true, subjectPublicKey: publicKeyFromSpkiDer(spkiDer) };
}

export function verifyUefiSecureBootChain(
  bundle: UefiSecureBootBundle,
  pinnedPkSpkiSha256: string,
): VerificationResult {
  // 1. Enforce complete canonical 4-tier hierarchy: PK-v1, KEK-v1, db-v1, db-v2
  for (const tier of EXPECTED_SECURE_BOOT_KEYS) {
    if (!bundle.endorsements[tier]) {
      return {
        ok: false,
        errorCode: "ERR_SB_MISSING_KEY_TIER",
        detail: `Required UEFI Secure Boot key tier '${tier}' is missing from trust chain.`,
      };
    }
  }

  const pkEndorsement = bundle.endorsements["PK-v1"]!;
  const kekEndorsement = bundle.endorsements["KEK-v1"]!;
  const dbV1Endorsement = bundle.endorsements["db-v1"]!;
  const dbV2Endorsement = bundle.endorsements["db-v2"]!;

  // 2. Verify PK-v1 matches pinned root and self-endorsement is valid
  if (pkEndorsement.subjectSpkiSha256 !== pinnedPkSpkiSha256) {
    return {
      ok: false,
      errorCode: "ERR_SB_UNTRUSTED_PK_ROOT",
      detail: "PK-v1 SPKI SHA-256 does not match pinned platform root.",
    };
  }
  const pkSpkiDer = Buffer.from(pkEndorsement.subjectSpkiDerBase64, "base64");
  const pkPubKey = publicKeyFromSpkiDer(pkSpkiDer);
  const pkCheck = verifyEndorsementWithIssuerKey(
    pkEndorsement,
    "PK-v1",
    "PK-v1",
    pkPubKey,
    pkEndorsement.subjectKeyId,
    pkEndorsement.subjectSpkiSha256,
  );
  if (!pkCheck.ok) return pkCheck;

  // 3. Verify KEK-v1 endorsed by PK-v1
  const kekCheck = verifyEndorsementWithIssuerKey(
    kekEndorsement,
    "KEK-v1",
    "PK-v1",
    pkCheck.subjectPublicKey,
    pkEndorsement.subjectKeyId,
    pkEndorsement.subjectSpkiSha256,
  );
  if (!kekCheck.ok) return kekCheck;

  // 4. Verify db-v1 and db-v2 endorsed by verified KEK-v1
  const dbV1Check = verifyEndorsementWithIssuerKey(
    dbV1Endorsement,
    "db-v1",
    "KEK-v1",
    kekCheck.subjectPublicKey,
    kekEndorsement.subjectKeyId,
    kekEndorsement.subjectSpkiSha256,
  );
  if (!dbV1Check.ok) return dbV1Check;

  const dbV2Check = verifyEndorsementWithIssuerKey(
    dbV2Endorsement,
    "db-v2",
    "KEK-v1",
    kekCheck.subjectPublicKey,
    kekEndorsement.subjectKeyId,
    kekEndorsement.subjectSpkiSha256,
  );
  if (!dbV2Check.ok) return dbV2Check;

  // 5. Verify EFI binary header & SHA-256 digest
  const detectedFormat = detectEfiImageFormat(bundle.efiImageBytes);
  if (!detectedFormat || detectedFormat !== bundle.authenticodeManifest.imageFormat) {
    return {
      ok: false,
      errorCode: "ERR_SB_INVALID_EFI_FORMAT",
      detail: `EFI image header format mismatch (detected=${String(detectedFormat)}, declared=${bundle.authenticodeManifest.imageFormat})`,
    };
  }
  const actualImageSha256 = sha256Hex(bundle.efiImageBytes);
  if (
    actualImageSha256 !== bundle.authenticodeManifest.imageSha256 ||
    bundle.efiImageBytes.length !== bundle.authenticodeManifest.imageByteLength
  ) {
    return {
      ok: false,
      errorCode: "ERR_SB_EFI_DIGEST_MISMATCH",
      detail: "EFI bootloader image SHA-256 digest mismatch (tamper detected).",
    };
  }

  // 6. Fail-closed dbx revocation check (image digest OR signer key digest)
  if (bundle.dbxRevokedImageDigests.includes(actualImageSha256)) {
    return {
      ok: false,
      errorCode: "ERR_SB_DBX_REVOKED",
      detail: `EFI image digest ${actualImageSha256.slice(0, 16)}... is revoked in UEFI dbx.`,
    };
  }
  if (bundle.dbxRevokedKeyDigests.includes(bundle.authenticodeManifest.signerSpkiSha256)) {
    return {
      ok: false,
      errorCode: "ERR_SB_DBX_REVOKED",
      detail: `Signer key ${bundle.authenticodeManifest.signerKeyId} is revoked in UEFI dbx.`,
    };
  }

  // 7. Reject unsigned EFI payload
  const sigBytes = Buffer.from(bundle.authenticodeManifest.signatureBase64, "base64");
  if (!bundle.authenticodeManifest.signatureBase64 || sigBytes.length === 0) {
    return {
      ok: false,
      errorCode: "ERR_SB_UNSIGNED_EFI_PAYLOAD",
      detail: `EFI bootloader ${bundle.authenticodeManifest.imagePath} is unsigned.`,
    };
  }

  // 8. Match signer against verified db-v1 / db-v2 trust anchors
  const matchedDb =
    bundle.authenticodeManifest.signerTier === "db-v1"
      ? { endorsement: dbV1Endorsement, pubKey: dbV1Check.subjectPublicKey }
      : bundle.authenticodeManifest.signerTier === "db-v2"
        ? { endorsement: dbV2Endorsement, pubKey: dbV2Check.subjectPublicKey }
        : null;

  if (
    !matchedDb ||
    matchedDb.endorsement.subjectKeyId !== bundle.authenticodeManifest.signerKeyId ||
    matchedDb.endorsement.subjectSpkiSha256 !== bundle.authenticodeManifest.signerSpkiSha256
  ) {
    return {
      ok: false,
      errorCode: "ERR_SB_UNTRUSTED_DB_SIGNER",
      detail: `EFI image signer ${bundle.authenticodeManifest.signerKeyId} does not match verified db trust store.`,
    };
  }

  // 9. Cryptographic Authenticode manifest verification
  const { signatureBase64: _sig, ...unsignedManifest } = bundle.authenticodeManifest;
  const verified = verifyCanonicalBytes(
    bundle.authenticodeManifest.signatureAlgorithm,
    authenticodeManifestSigningBytes(unsignedManifest),
    matchedDb.pubKey,
    sigBytes,
  );
  if (!verified) {
    return {
      ok: false,
      errorCode: "ERR_SB_INVALID_IMAGE_SIGNATURE",
      detail: `EFI Authenticode manifest signature verification failed for ${bundle.authenticodeManifest.imagePath}.`,
    };
  }

  return {
    ok: true,
    errorCode: null,
    detail: `UEFI Secure Boot 4-tier chain (PK-v1->KEK-v1->${bundle.authenticodeManifest.signerTier}) verified ${bundle.authenticodeManifest.imagePath} (${detectedFormat}).`,
  };
}

// ---------------------------------------------------------------------------
// Pillar B: AVB 2.0 vbmeta_a/b & A/B Slot Failover State Machine
// ---------------------------------------------------------------------------

function align64(n: number): number {
  return (n + 63) & ~63;
}

export function encodeAvbHashDescriptor(desc: {
  partitionName: string;
  imageSize: number;
  salt: Uint8Array;
  digest: Uint8Array;
}): Uint8Array {
  const partNameBytes = Buffer.from(desc.partitionName, "utf8");
  const hashAlgBuf = new Uint8Array(32);
  hashAlgBuf.set(Buffer.from("sha256", "ascii"), 0);

  // AvbHashDescriptor body after 16-byte AvbDescriptor header (tag + num_bytes_following):
  // image_size(8) + hash_algorithm(32) + partition_name_len(4) + salt_len(4) + digest_len(4) + flags(4) + reserved(60) = 116 bytes
  const fixedBodyLen = 116;
  const rawFollowing = fixedBodyLen + partNameBytes.length + desc.salt.length + desc.digest.length;
  const paddedFollowing = (rawFollowing + 7) & ~7;
  const totalLen = 16 + paddedFollowing;

  const buf = new Uint8Array(totalLen);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, AVB_DESCRIPTOR_TAG_HASH, false);
  dv.setBigUint64(8, BigInt(paddedFollowing), false);
  dv.setBigUint64(16, BigInt(desc.imageSize), false);
  buf.set(hashAlgBuf, 24);
  dv.setUint32(56, partNameBytes.length, false);
  dv.setUint32(60, desc.salt.length, false);
  dv.setUint32(64, desc.digest.length, false);
  dv.setUint32(68, 0, false); // flags
  // bytes [72..132) reserved zero
  let cursor = 132;
  buf.set(partNameBytes, cursor);
  cursor += partNameBytes.length;
  buf.set(desc.salt, cursor);
  cursor += desc.salt.length;
  buf.set(desc.digest, cursor);
  return buf;
}

export function decodeAvbHashDescriptors(descriptorsBytes: Uint8Array): AvbPartitionDescriptor[] {
  const out: AvbPartitionDescriptor[] = [];
  let offset = 0;
  const dv = new DataView(
    descriptorsBytes.buffer,
    descriptorsBytes.byteOffset,
    descriptorsBytes.byteLength,
  );
  while (offset + 16 <= descriptorsBytes.length) {
    const tag = dv.getBigUint64(offset, false);
    const numFollowing = Number(dv.getBigUint64(offset + 8, false));
    if (tag === 0n && numFollowing === 0) break;
    if (numFollowing < 116 || offset + 16 + numFollowing > descriptorsBytes.length) {
      throw new SecureBootAvbError(
        "ERR_AVB_CORRUPT_DESCRIPTOR",
        `Corrupt AVB descriptor at offset ${offset} (numFollowing=${numFollowing})`,
      );
    }
    if (tag === AVB_DESCRIPTOR_TAG_HASH) {
      const imageSize = Number(dv.getBigUint64(offset + 16, false));
      const hashAlgRaw = Buffer.from(descriptorsBytes.subarray(offset + 24, offset + 56))
        .toString("ascii")
        .replace(/\0+$/, "");
      const partNameLen = dv.getUint32(offset + 56, false);
      const saltLen = dv.getUint32(offset + 60, false);
      const digestLen = dv.getUint32(offset + 64, false);
      const bodyStart = offset + 132;
      const bodyEnd = bodyStart + partNameLen + saltLen + digestLen;
      if (bodyEnd > offset + 16 + numFollowing) {
        throw new SecureBootAvbError(
          "ERR_AVB_CORRUPT_DESCRIPTOR",
          "AVB hash descriptor variable fields overflow descriptor length.",
        );
      }
      if (hashAlgRaw !== "sha256") {
        throw new SecureBootAvbError(
          "ERR_AVB_UNSUPPORTED_HASH_ALG",
          `Unsupported AVB hash descriptor algorithm '${hashAlgRaw}'.`,
        );
      }
      const partitionName = Buffer.from(
        descriptorsBytes.subarray(bodyStart, bodyStart + partNameLen),
      ).toString("utf8");
      const saltHex = Buffer.from(
        descriptorsBytes.subarray(bodyStart + partNameLen, bodyStart + partNameLen + saltLen),
      ).toString("hex");
      const digestHex = Buffer.from(
        descriptorsBytes.subarray(
          bodyStart + partNameLen + saltLen,
          bodyStart + partNameLen + saltLen + digestLen,
        ),
      ).toString("hex");
      out.push({
        partitionName,
        imageSize,
        hashAlgorithm: "sha256",
        saltHex,
        digestHex,
      });
    }
    offset += 16 + numFollowing;
  }
  return out;
}

export function buildSignedAvbVbmetaImage(input: AvbVbmetaBuildInput): {
  vbmetaBytes: Uint8Array;
  vbmetaSha256: string;
  descriptors: AvbPartitionDescriptor[];
} {
  if (input.signingKey.algorithm !== "rsa-sha256") {
    throw new SecureBootAvbError(
      "ERR_AVB_INVALID_SIGNING_KEY",
      "AVB 2.0 SHA256_RSA2048 vbmeta image requires an RSA-2048 signing key.",
    );
  }

  const encodedDescs: Uint8Array[] = [];
  const parsedDescs: AvbPartitionDescriptor[] = [];
  for (const part of input.partitions) {
    const digest = createHash("sha256").update(part.salt).update(part.imageBytes).digest();
    encodedDescs.push(
      encodeAvbHashDescriptor({
        partitionName: part.partitionName,
        imageSize: part.imageBytes.length,
        salt: part.salt,
        digest,
      }),
    );
    parsedDescs.push({
      partitionName: part.partitionName,
      imageSize: part.imageBytes.length,
      hashAlgorithm: "sha256",
      saltHex: Buffer.from(part.salt).toString("hex"),
      digestHex: digest.toString("hex"),
    });
  }

  let descriptorsTotalLen = 0;
  for (const d of encodedDescs) descriptorsTotalLen += d.length;
  const descriptorsConcat = new Uint8Array(descriptorsTotalLen);
  let dCursor = 0;
  for (const d of encodedDescs) {
    descriptorsConcat.set(d, dCursor);
    dCursor += d.length;
  }

  const pubKeyDer = input.signingKey.spkiDer;
  const auxRawLen = descriptorsConcat.length + pubKeyDer.length;
  const auxBlockSize = align64(auxRawLen);
  const auxBlock = new Uint8Array(auxBlockSize);
  auxBlock.set(descriptorsConcat, 0);
  auxBlock.set(pubKeyDer, descriptorsConcat.length);

  // Build 256-byte AvbVBMetaImageHeader matching Android AVB 2.0 layout
  const header = new Uint8Array(AVB_VBMETA_HEADER_SIZE);
  const hdv = new DataView(header.buffer);
  header.set(Buffer.from("AVB0", "ascii"), 0);
  hdv.setUint32(4, 1, false); // required_libavb_version_major
  hdv.setUint32(8, 4, false); // required_libavb_version_minor
  hdv.setBigUint64(12, BigInt(AVB_AUTH_BLOCK_SIZE), false);
  hdv.setBigUint64(20, BigInt(auxBlockSize), false);
  hdv.setUint32(28, input.algorithmType ?? AVB_ALGORITHM_TYPE_SHA256_RSA2048, false);
  hdv.setBigUint64(32, 0n, false); // hash_offset
  hdv.setBigUint64(40, 32n, false); // hash_size
  hdv.setBigUint64(48, 32n, false); // signature_offset
  hdv.setBigUint64(56, 256n, false); // signature_size (RSA-2048 = 256B)
  hdv.setBigUint64(64, BigInt(descriptorsConcat.length), false); // public_key_offset
  hdv.setBigUint64(72, BigInt(pubKeyDer.length), false); // public_key_size
  hdv.setBigUint64(80, 0n, false); // public_key_metadata_offset
  hdv.setBigUint64(88, 0n, false); // public_key_metadata_size
  hdv.setBigUint64(96, 0n, false); // descriptors_offset
  hdv.setBigUint64(104, BigInt(descriptorsConcat.length), false); // descriptors_size
  hdv.setBigUint64(112, input.rollbackIndex, false);
  hdv.setUint32(120, input.flags ?? 0, false);
  hdv.setUint32(124, 0, false); // rollback_index_location
  const releaseStr = Buffer.from(`aiueos-7735hs-avb2-slot-${input.slot}`, "ascii");
  header.set(releaseStr.subarray(0, 47), 128);

  // Authentication data block: SHA-256(header || auxBlock) + RSA-2048 SHA-256 signature over (header || auxBlock)
  const signedInput = Buffer.concat([header, auxBlock]);
  const authHash = createHash("sha256").update(signedInput).digest();
  const signature = signCanonicalBytes("rsa-sha256", signedInput, input.signingKey.privateKey);
  if (signature.length !== 256) {
    throw new SecureBootAvbError(
      "ERR_AVB_SIGNATURE_LENGTH",
      `Expected 256-byte RSA-2048 signature, got ${signature.length}.`,
    );
  }
  const authBlock = new Uint8Array(AVB_AUTH_BLOCK_SIZE);
  authBlock.set(authHash, 0);
  authBlock.set(signature, 32);

  const vbmetaBytes = new Uint8Array(header.length + authBlock.length + auxBlock.length);
  vbmetaBytes.set(header, 0);
  vbmetaBytes.set(authBlock, header.length);
  vbmetaBytes.set(auxBlock, header.length + authBlock.length);

  return {
    vbmetaBytes,
    vbmetaSha256: sha256Hex(vbmetaBytes),
    descriptors: parsedDescs,
  };
}

export function verifySignedAvbVbmetaImage(params: {
  slot: BootSlotId;
  vbmetaBytes: Uint8Array;
  storedRollbackIndex: bigint;
  trustedAvbKey: PublicKeySummary;
  partitionImages: Record<string, Uint8Array>;
  expectedPartitions: string[];
}): AvbVbmetaVerifiedInfo | { ok: false; errorCode: string; detail: string } {
  const { slot, vbmetaBytes, storedRollbackIndex, trustedAvbKey, partitionImages, expectedPartitions } =
    params;

  if (vbmetaBytes.length < AVB_VBMETA_HEADER_SIZE) {
    return {
      ok: false,
      errorCode: "ERR_AVB_HEADER_TOO_SHORT",
      detail: `vbmeta_${slot} length ${vbmetaBytes.length} < 256 bytes`,
    };
  }

  const header = vbmetaBytes.subarray(0, AVB_VBMETA_HEADER_SIZE);
  // Reuse canonical header + rollback + flags verification from aosp-oracle-harness.mts
  const headerCheck = verifyAvbVbmetaHeader(header, storedRollbackIndex);
  if (!headerCheck.ok) {
    return headerCheck;
  }

  const hdv = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const authSize = Number(hdv.getBigUint64(12, false));
  const auxSize = Number(hdv.getBigUint64(20, false));
  const algorithmType = hdv.getUint32(28, false);
  const hashOffset = Number(hdv.getBigUint64(32, false));
  const hashSize = Number(hdv.getBigUint64(40, false));
  const sigOffset = Number(hdv.getBigUint64(48, false));
  const sigSize = Number(hdv.getBigUint64(56, false));
  const pubKeyOffset = Number(hdv.getBigUint64(64, false));
  const pubKeySize = Number(hdv.getBigUint64(72, false));
  const descOffset = Number(hdv.getBigUint64(96, false));
  const descSize = Number(hdv.getBigUint64(104, false));

  if (algorithmType !== AVB_ALGORITHM_TYPE_SHA256_RSA2048) {
    return {
      ok: false,
      errorCode: "ERR_AVB_UNSUPPORTED_ALGORITHM",
      detail: `Expected algorithm_type=${AVB_ALGORITHM_TYPE_SHA256_RSA2048}, got ${algorithmType}`,
    };
  }

  const expectedTotal = AVB_VBMETA_HEADER_SIZE + authSize + auxSize;
  if (vbmetaBytes.length < expectedTotal) {
    return {
      ok: false,
      errorCode: "ERR_AVB_TRUNCATED_IMAGE",
      detail: `vbmeta_${slot} truncated: ${vbmetaBytes.length} < ${expectedTotal}`,
    };
  }

  const authBlock = vbmetaBytes.subarray(AVB_VBMETA_HEADER_SIZE, AVB_VBMETA_HEADER_SIZE + authSize);
  const auxBlock = vbmetaBytes.subarray(
    AVB_VBMETA_HEADER_SIZE + authSize,
    AVB_VBMETA_HEADER_SIZE + authSize + auxSize,
  );

  if (
    hashOffset + hashSize > authBlock.length ||
    sigOffset + sigSize > authBlock.length ||
    pubKeyOffset + pubKeySize > auxBlock.length ||
    descOffset + descSize > auxBlock.length
  ) {
    return {
      ok: false,
      errorCode: "ERR_AVB_INVALID_OFFSETS",
      detail: `vbmeta_${slot} auth/aux offsets exceed block boundaries.`,
    };
  }

  const embeddedSpkiDer = Buffer.from(auxBlock.subarray(pubKeyOffset, pubKeyOffset + pubKeySize));
  const embeddedSpkiSha256 = sha256Hex(embeddedSpkiDer);
  if (embeddedSpkiSha256 !== trustedAvbKey.spkiSha256) {
    return {
      ok: false,
      errorCode: "ERR_AVB_UNTRUSTED_SIGNER",
      detail: `vbmeta_${slot} signer SPKI ${embeddedSpkiSha256.slice(0, 12)} != trusted ${trustedAvbKey.spkiSha256.slice(0, 12)}`,
    };
  }

  const signedInput = Buffer.concat([header, auxBlock]);
  const storedHashHex = Buffer.from(authBlock.subarray(hashOffset, hashOffset + hashSize)).toString("hex");
  const actualHashHex = sha256Hex(signedInput);
  if (storedHashHex !== actualHashHex) {
    return {
      ok: false,
      errorCode: "ERR_AVB_AUTH_HASH_MISMATCH",
      detail: `vbmeta_${slot} authentication hash mismatch.`,
    };
  }

  const sigBytes = authBlock.subarray(sigOffset, sigOffset + sigSize);
  const pubKey = publicKeyFromSpkiDer(embeddedSpkiDer);
  const sigOk = verifyCanonicalBytes("rsa-sha256", signedInput, pubKey, sigBytes);
  if (!sigOk) {
    return {
      ok: false,
      errorCode: "ERR_AVB_INVALID_SIGNATURE",
      detail: `vbmeta_${slot} RSA-2048 SHA-256 signature verification failed.`,
    };
  }

  let descriptors: AvbPartitionDescriptor[];
  try {
    descriptors = decodeAvbHashDescriptors(auxBlock.subarray(descOffset, descOffset + descSize));
  } catch (err) {
    const code = err instanceof SecureBootAvbError ? err.code : "ERR_AVB_CORRUPT_DESCRIPTOR";
    return { ok: false, errorCode: code, detail: err instanceof Error ? err.message : String(err) };
  }

  for (const expectedName of expectedPartitions) {
    const desc = descriptors.find((d) => d.partitionName === expectedName);
    if (!desc) {
      return {
        ok: false,
        errorCode: "ERR_AVB_MISSING_DESCRIPTOR",
        detail: `vbmeta_${slot} missing hash descriptor for partition '${expectedName}'.`,
      };
    }
    const partBytes = partitionImages[expectedName];
    if (!partBytes) {
      return {
        ok: false,
        errorCode: "ERR_AVB_MISSING_PARTITION_IMAGE",
        detail: `Missing partition image bytes for '${expectedName}'.`,
      };
    }
    if (partBytes.length !== desc.imageSize) {
      return {
        ok: false,
        errorCode: "ERR_AVB_PARTITION_SIZE_MISMATCH",
        detail: `Partition '${expectedName}' size ${partBytes.length} != descriptor ${desc.imageSize}.`,
      };
    }
    const salt = Buffer.from(desc.saltHex, "hex");
    const actualDigest = createHash("sha256").update(salt).update(partBytes).digest("hex");
    if (actualDigest !== desc.digestHex) {
      return {
        ok: false,
        errorCode: "ERR_AVB_PARTITION_DIGEST_MISMATCH",
        detail: `Partition '${expectedName}' SHA-256 digest mismatch (tamper detected).`,
      };
    }
  }

  return {
    ok: true,
    slot,
    rollbackIndex: headerCheck.rollbackIndex.toString(),
    algorithmType,
    signerKeyId: trustedAvbKey.keyId,
    signerSpkiSha256: embeddedSpkiSha256,
    vbmetaSha256: sha256Hex(vbmetaBytes),
    descriptors,
  };
}

// --- A/B Metadata & Boot State Machine ---

export function sealAwaiAbMetadata(
  partitionGuid: string,
  slots: [AwaiAbSlotRecord, AwaiAbSlotRecord],
): AwaiAbMetadataRecord {
  const canonicalBytes = encodeDagCbor({
    schema: "aiueos.awai-ab-metadata.v1",
    partitionName: "awai_ab_metadata",
    partitionGuid,
    slots: slots.map((s) => ({
      slot: s.slot,
      priority: s.priority,
      triesRemaining: s.triesRemaining,
      successfulBoot: s.successfulBoot,
      verityCorrupted: s.verityCorrupted,
    })),
  });
  const crc32Hex = formatCrc32Hex(computeIeeeCrc32(canonicalBytes));
  return {
    schema: "aiueos.awai-ab-metadata.v1",
    partitionName: "awai_ab_metadata",
    partitionGuid,
    slots: [{ ...slots[0] }, { ...slots[1] }],
    crc32Hex,
  };
}

export function verifyAwaiAbMetadataCrc(meta: AwaiAbMetadataRecord): boolean {
  const recomputed = sealAwaiAbMetadata(meta.partitionGuid, meta.slots);
  return recomputed.crc32Hex === meta.crc32Hex;
}

function bootStateSigningBytes(
  state: Omit<AwaiBootStateRecord, "sealSignatureBase64">,
): Uint8Array {
  return encodeDagCbor({
    schema: state.schema,
    partitionName: state.partitionName,
    partitionGuid: state.partitionGuid,
    activeSlot: state.activeSlot,
    storedRollbackIndex: state.storedRollbackIndex,
    bootAttempts: state.bootAttempts,
    failoverCount: state.failoverCount,
    lastVerifiedVbmetaDigest: state.lastVerifiedVbmetaDigest,
    sealKeyId: state.sealKeyId,
    sealSpkiSha256: state.sealSpkiSha256,
    sealAlgorithm: state.sealAlgorithm,
  });
}

export function sealAwaiBootState(
  unsigned: Omit<AwaiBootStateRecord, "sealSignatureBase64" | "sealKeyId" | "sealSpkiSha256" | "sealAlgorithm">,
  sealKey: EphemeralKeyPair,
): AwaiBootStateRecord {
  if (sealKey.algorithm !== "ed25519") {
    throw new SecureBootAvbError(
      "ERR_BOOT_STATE_SEAL_KEY",
      "awai_boot_state seal requires an Ed25519 signing key.",
    );
  }
  const base: Omit<AwaiBootStateRecord, "sealSignatureBase64"> = {
    ...unsigned,
    sealKeyId: sealKey.keyId,
    sealSpkiSha256: sealKey.spkiSha256,
    sealAlgorithm: "ed25519",
  };
  const sig = signCanonicalBytes("ed25519", bootStateSigningBytes(base), sealKey.privateKey);
  return {
    ...base,
    sealSignatureBase64: sig.toString("base64"),
  };
}

export function verifyAwaiBootStateSeal(
  state: AwaiBootStateRecord,
  sealPublicKey: KeyObject,
  expectedSpkiSha256: string,
): boolean {
  if (state.sealSpkiSha256 !== expectedSpkiSha256) return false;
  const { sealSignatureBase64, ...unsigned } = state;
  const sig = Buffer.from(sealSignatureBase64, "base64");
  if (sig.length === 0) return false;
  return verifyCanonicalBytes("ed25519", bootStateSigningBytes(unsigned), sealPublicKey, sig);
}

function toOracleSlots(slots: [AwaiAbSlotRecord, AwaiAbSlotRecord]): [BootSlotState, BootSlotState] {
  return [
    {
      slot: slots[0].slot === "a" ? "_a" : "_b",
      priority: slots[0].priority,
      triesRemaining: slots[0].triesRemaining,
      successfulBoot: slots[0].successfulBoot,
      verityCorrupted: slots[0].verityCorrupted,
    },
    {
      slot: slots[1].slot === "a" ? "_a" : "_b",
      priority: slots[1].priority,
      triesRemaining: slots[1].triesRemaining,
      successfulBoot: slots[1].successfulBoot,
      verityCorrupted: slots[1].verityCorrupted,
    },
  ];
}

export function selectActiveSlotFromMetadata(
  meta: AwaiAbMetadataRecord,
):
  | { ok: true; selectedSlot: BootSlotId; fallbackTriggered: boolean }
  | { ok: false; errorCode: string; detail: string } {
  if (!verifyAwaiAbMetadataCrc(meta)) {
    return {
      ok: false,
      errorCode: "ERR_AB_METADATA_CRC_MISMATCH",
      detail: "awai_ab_metadata CRC32 verification failed.",
    };
  }
  const decision = selectActiveBootSlot(toOracleSlots(meta.slots));
  if (!decision.ok) return decision;
  return {
    ok: true,
    selectedSlot: decision.selectedSlot === "_a" ? "a" : "b",
    fallbackTriggered: decision.fallbackTriggered,
  };
}

export function recordFailedBootAttempt(
  meta: AwaiAbMetadataRecord,
  slot: BootSlotId,
): AwaiAbMetadataRecord {
  const nextSlots: [AwaiAbSlotRecord, AwaiAbSlotRecord] = [
    { ...meta.slots[0] },
    { ...meta.slots[1] },
  ];
  const target = nextSlots.find((s) => s.slot === slot);
  if (!target) {
    throw new SecureBootAvbError("ERR_AB_UNKNOWN_SLOT", `Unknown boot slot '${slot}'.`);
  }
  if (!target.successfulBoot && target.triesRemaining > 0) {
    target.triesRemaining -= 1;
  }
  return sealAwaiAbMetadata(meta.partitionGuid, nextSlots);
}

export function markBootSuccessful(
  meta: AwaiAbMetadataRecord,
  slot: BootSlotId,
): AwaiAbMetadataRecord {
  const nextSlots: [AwaiAbSlotRecord, AwaiAbSlotRecord] = [
    { ...meta.slots[0] },
    { ...meta.slots[1] },
  ];
  for (const s of nextSlots) {
    if (s.slot === slot) {
      s.priority = 15;
      s.successfulBoot = true;
      s.triesRemaining = 0;
      s.verityCorrupted = false;
    } else {
      s.priority = 0;
      s.successfulBoot = false;
      s.triesRemaining = 0;
    }
  }
  return sealAwaiAbMetadata(meta.partitionGuid, nextSlots);
}

// ---------------------------------------------------------------------------
// Pillar C: ADR-0093 Credential Card & Green-Cross (ADR-2608130100) Gate
// ---------------------------------------------------------------------------

export function evaluateFiveWayGreenCrossGate(input: FiveWayGrantInput): VerificationResult {
  // 1. ADR-2608130100: egress must be strictly "off"
  if (input.egress !== "off") {
    return {
      ok: false,
      errorCode: "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      detail: `Green-Cross (ADR-2608130100) requires egress='off', received '${input.egress}'.`,
    };
  }
  // 2. ADR-2608130100: zero silent unreviewed fallback
  if (input.unreviewedFallbackAllowed) {
    return {
      ok: false,
      errorCode: "ERR_GREEN_CROSS_UNREVIEWED_FALLBACK",
      detail: "Green-Cross (ADR-2608130100) strictly forbids silent unreviewed provider fallback.",
    };
  }
  // 3. ADR-0093: Credential Card non-exportability overrides ALL capability grants
  if (FORBIDDEN_CREDENTIAL_EXPORT_ACTIONS.has(input.action)) {
    return {
      ok: false,
      errorCode: "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
      detail: `ADR-0093 strictly forbids raw private key export action '${input.action}'.`,
    };
  }
  // 4. Deny-by-default 5-way capability grant intersection
  const missingLayers: string[] = [];
  for (const layer of GREEN_CROSS_GRANT_LAYERS) {
    const layerSet = input.grants[layer];
    if (!layerSet || !layerSet.has(input.action)) {
      missingLayers.push(layer);
    }
  }
  if (missingLayers.length > 0) {
    return {
      ok: false,
      errorCode: "ERR_GRANT_5WAY_INTERSECTION_DENY",
      detail: `Action '${input.action}' denied by 5-way default-deny grant intersection (missing: ${missingLayers.join(", ")}).`,
    };
  }

  return {
    ok: true,
    errorCode: null,
    detail: `Action '${input.action}' admitted by Green-Cross egress='off' + 5-way grant intersection.`,
  };
}

// ---------------------------------------------------------------------------
// Top-Level Cryptographic Verification Execution & Receipt Sealing
// ---------------------------------------------------------------------------

function extractCanonicalAbPartitions(partitions: GptPartitionSpec[]): Array<{
  number: number;
  name: string;
  firstLba: number;
  sectors: number;
  guid: string;
}> {
  const byName = new Map(partitions.map((p) => [p.name, p]));
  const bound: Array<{
    number: number;
    name: string;
    firstLba: number;
    sectors: number;
    guid: string;
  }> = [];

  for (const requiredName of EXPECTED_AB_PARTITIONS) {
    const found = byName.get(requiredName);
    if (!found) {
      throw new SecureBootAvbError(
        "ERR_MISSING_AB_GPT_PARTITION",
        `Canonical 7735HS GPT table is missing required A/B partition '${requiredName}'.`,
      );
    }
    bound.push({
      number: found.number,
      name: found.name,
      firstLba: found.firstLba,
      sectors: found.sectors,
      guid: found.guid,
    });
  }
  return bound;
}

function buildCanonicalPayloadForCid(
  receipt: SecureBootAvbReceiptPayload,
): SecureBootAvbReceiptPayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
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
    adrRefs: receipt.adrRefs,
    crossVerification: receipt.crossVerification,
    uefiSecureBoot: receipt.uefiSecureBoot,
    avb2AndAbFailover: receipt.avb2AndAbFailover,
    credentialCardAndGreenCross: receipt.credentialCardAndGreenCross,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function run7735hsSecureBootAvbVerification(
  options: RunVerifierOptions & { evidenceLevel?: "crypto-sim" | "qemu" } = {},
): SecureBootAvbReceiptOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const evidenceLevel = options.evidenceLevel ?? "crypto-sim";

  // 1. Load & validate canonical 7735HS profile, hardware spec, and P5 manifest CID
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");

  const hwKeys = bundle.hardware.firmware.secureBoot.keyHierarchy;
  if (
    !bundle.hardware.firmware.secureBoot.required ||
    hwKeys.length !== EXPECTED_SECURE_BOOT_KEYS.length ||
    EXPECTED_SECURE_BOOT_KEYS.some((k, idx) => hwKeys[idx] !== k)
  ) {
    throw new SecureBootAvbError(
      "ERR_SB_HARDWARE_SPEC_MISMATCH",
      `hardware-7735hs.json secureBoot.keyHierarchy must equal [${EXPECTED_SECURE_BOOT_KEYS.join(", ")}].`,
    );
  }

  const boundAbPartitions = extractCanonicalAbPartitions(bundle.hardware.storage.gpt.partitions);
  const abMetadataPart = boundAbPartitions.find((p) => p.name === "awai_ab_metadata")!;
  const bootStatePart = boundAbPartitions.find((p) => p.name === "awai_boot_state")!;
  const manifest = build7735hsP5Manifest({ repoRoot });

  // 2. Generate ephemeral in-memory keyring (RSA-2048 SHA-256 + Ed25519; private keys never leave memory)
  const keyring = options.keyring ?? generateEphemeralVerificationKeyring();

  // =========================================================================
  // Pillar A: UEFI Secure Boot 4-Tier Trust Chain
  // =========================================================================
  const pkEndorsement = createSignedKeyEndorsement(keyring.pkV1, "PK-v1", keyring.pkV1, "PK-v1");
  const kekEndorsement = createSignedKeyEndorsement(keyring.kekV1, "KEK-v1", keyring.pkV1, "PK-v1");
  const dbV1Endorsement = createSignedKeyEndorsement(keyring.dbV1, "db-v1", keyring.kekV1, "KEK-v1");
  const dbV2Endorsement = createSignedKeyEndorsement(keyring.dbV2, "db-v2", keyring.kekV1, "KEK-v1");

  const efiBootPeImage = buildSyntheticEfiBootloaderImage("PE32+/EFI", "BOOTX64-v2-prod");
  const efiBootElfImage = buildSyntheticEfiBootloaderImage("ELF64", "AIUEOS-STAGE1-v1-compat");

  const manifestDbV2 = createEfiAuthenticodeManifest(
    efiBootPeImage,
    "\\EFI\\BOOT\\BOOTX64.EFI",
    keyring.dbV2,
    "db-v2",
  );
  const manifestDbV1 = createEfiAuthenticodeManifest(
    efiBootElfImage,
    "\\EFI\\AIUEOS\\STAGE1.ELF",
    keyring.dbV1,
    "db-v1",
  );

  const validEndorsements: Record<SecureBootKeyTier, SignedKeyEndorsement> = {
    "PK-v1": pkEndorsement,
    "KEK-v1": kekEndorsement,
    "db-v1": dbV1Endorsement,
    "db-v2": dbV2Endorsement,
  };

  const sbPositiveDbV2 = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: manifestDbV2,
    },
    keyring.pkV1.spkiSha256,
  );
  const sbPositiveDbV1 = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootElfImage,
      authenticodeManifest: manifestDbV1,
    },
    keyring.pkV1.spkiSha256,
  );

  if (!sbPositiveDbV2.ok || !sbPositiveDbV1.ok) {
    throw new SecureBootAvbError(
      "ERR_SB_POSITIVE_CONTROL_FAILED",
      `UEFI Secure Boot positive verification failed: db-v2=${sbPositiveDbV2.detail}; db-v1=${sbPositiveDbV1.detail}`,
    );
  }

  // Negative controls for Pillar A
  const negDbxImage = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [manifestDbV2.imageSha256],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: manifestDbV2,
    },
    keyring.pkV1.spkiSha256,
  );
  const negDbxKey = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [keyring.dbV1.spkiSha256],
      efiImageBytes: efiBootElfImage,
      authenticodeManifest: manifestDbV1,
    },
    keyring.pkV1.spkiSha256,
  );
  const negUnsignedEfi = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: { ...manifestDbV2, signatureBase64: "" },
    },
    keyring.pkV1.spkiSha256,
  );

  // Rogue KEK forged with a signature not produced by PK-v1 (must fail crypto verification as ERR_SB_UNTRUSTED_KEK_SIGNER)
  const rogueKekUnsigned: Omit<SignedKeyEndorsement, "signatureBase64"> = {
    schema: "aiueos.uefi.key-endorsement.v1",
    subjectKeyId: keyring.rogueKek.keyId,
    subjectTier: "KEK-v1",
    subjectAlgorithm: keyring.rogueKek.algorithm,
    subjectSpkiSha256: keyring.rogueKek.spkiSha256,
    subjectSpkiDerBase64: keyring.rogueKek.spkiDer.toString("base64"),
    issuerKeyId: keyring.pkV1.keyId,
    issuerTier: "PK-v1",
    issuerSpkiSha256: keyring.pkV1.spkiSha256,
    keyClass: "product",
    signatureAlgorithm: keyring.pkV1.algorithm,
  };
  const rogueKekEndorsement: SignedKeyEndorsement = {
    ...rogueKekUnsigned,
    signatureBase64: signCanonicalBytes(
      keyring.rogueKek.algorithm,
      keyEndorsementSigningBytes(rogueKekUnsigned),
      keyring.rogueKek.privateKey,
    ).toString("base64"),
  };
  const rogueDbV2Endorsement = createSignedKeyEndorsement(
    keyring.rogueDb,
    "db-v2",
    keyring.rogueKek,
    "KEK-v1",
  );
  const negUntrustedKek = verifyUefiSecureBootChain(
    {
      endorsements: {
        "PK-v1": pkEndorsement,
        "KEK-v1": rogueKekEndorsement,
        "db-v1": dbV1Endorsement,
        "db-v2": rogueDbV2Endorsement,
      },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: createEfiAuthenticodeManifest(
        efiBootPeImage,
        "\\EFI\\BOOT\\BOOTX64.EFI",
        keyring.rogueDb,
        "db-v2",
      ),
    },
    keyring.pkV1.spkiSha256,
  );

  const negMissingPk = verifyUefiSecureBootChain(
    {
      endorsements: {
        "KEK-v1": kekEndorsement,
        "db-v1": dbV1Endorsement,
        "db-v2": dbV2Endorsement,
      },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: manifestDbV2,
    },
    keyring.pkV1.spkiSha256,
  );

  const negMissingDbV2 = verifyUefiSecureBootChain(
    {
      endorsements: {
        "PK-v1": pkEndorsement,
        "KEK-v1": kekEndorsement,
        "db-v1": dbV1Endorsement,
      },
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: manifestDbV2,
    },
    keyring.pkV1.spkiSha256,
  );

  const tamperedEfiBytes = new Uint8Array(efiBootPeImage);
  tamperedEfiBytes[tamperedEfiBytes.length - 1] ^= 0xff;
  const negTamperedEfi = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: tamperedEfiBytes,
      authenticodeManifest: manifestDbV2,
    },
    keyring.pkV1.spkiSha256,
  );

  const forgedSigBuf = Buffer.from(manifestDbV2.signatureBase64, "base64");
  forgedSigBuf[0] ^= 0x55;
  const negForgedSig = verifyUefiSecureBootChain(
    {
      endorsements: validEndorsements,
      dbxRevokedImageDigests: [],
      dbxRevokedKeyDigests: [],
      efiImageBytes: efiBootPeImage,
      authenticodeManifest: { ...manifestDbV2, signatureBase64: forgedSigBuf.toString("base64") },
    },
    keyring.pkV1.spkiSha256,
  );

  const uefiNegativeControls = {
    revokedDbxImageRejected: !negDbxImage.ok && negDbxImage.errorCode === "ERR_SB_DBX_REVOKED",
    revokedDbxKeyRejected: !negDbxKey.ok && negDbxKey.errorCode === "ERR_SB_DBX_REVOKED",
    unsignedEfiPayloadRejected:
      !negUnsignedEfi.ok && negUnsignedEfi.errorCode === "ERR_SB_UNSIGNED_EFI_PAYLOAD",
    untrustedKekSignerRejected:
      !negUntrustedKek.ok && negUntrustedKek.errorCode === "ERR_SB_UNTRUSTED_KEK_SIGNER",
    missingPkV1Rejected: !negMissingPk.ok && negMissingPk.errorCode === "ERR_SB_MISSING_KEY_TIER",
    missingDbV2Rejected:
      !negMissingDbV2.ok && negMissingDbV2.errorCode === "ERR_SB_MISSING_KEY_TIER",
    tamperedEfiDigestRejected:
      !negTamperedEfi.ok && negTamperedEfi.errorCode === "ERR_SB_EFI_DIGEST_MISMATCH",
    forgedAuthenticodeSignatureRejected:
      !negForgedSig.ok && negForgedSig.errorCode === "ERR_SB_INVALID_IMAGE_SIGNATURE",
  };

  // =========================================================================
  // Pillar B: AVB 2.0 vbmeta_a/b & Deterministic A/B Slot Failover State Machine
  // =========================================================================
  const bootAImage = Buffer.from("AIUEOS-7735HS-BOOT-A-KERNEL-INITRD-V42", "utf8");
  const vendorBootAImage = Buffer.from("AIUEOS-7735HS-VENDOR-BOOT-A-DTB-MODULES-V42", "utf8");
  const bootBImage = Buffer.from("AIUEOS-7735HS-BOOT-B-KERNEL-INITRD-V43", "utf8");
  const vendorBootBImage = Buffer.from("AIUEOS-7735HS-VENDOR-BOOT-B-DTB-MODULES-V43", "utf8");

  const vbmetaABuilt = buildSignedAvbVbmetaImage({
    slot: "a",
    rollbackIndex: 42n,
    signingKey: keyring.avbRootKey,
    partitions: [
      { partitionName: "boot_a", imageBytes: bootAImage, salt: Buffer.from("aiueos-salt-boot-a", "utf8") },
      {
        partitionName: "vendor_boot_a",
        imageBytes: vendorBootAImage,
        salt: Buffer.from("aiueos-salt-vendor-boot-a", "utf8"),
      },
    ],
  });

  const vbmetaBBuilt = buildSignedAvbVbmetaImage({
    slot: "b",
    rollbackIndex: 43n,
    signingKey: keyring.avbRootKey,
    partitions: [
      { partitionName: "boot_b", imageBytes: bootBImage, salt: Buffer.from("aiueos-salt-boot-b", "utf8") },
      {
        partitionName: "vendor_boot_b",
        imageBytes: vendorBootBImage,
        salt: Buffer.from("aiueos-salt-vendor-boot-b", "utf8"),
      },
    ],
  });

  const avbSignerPub = toPublicKeySummary(keyring.avbRootKey);
  const initialStoredRollback = 42n;

  const verifyVbmetaA = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmetaABuilt.vbmetaBytes,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_a: bootAImage, vendor_boot_a: vendorBootAImage },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });

  const verifyVbmetaB = verifySignedAvbVbmetaImage({
    slot: "b",
    vbmetaBytes: vbmetaBBuilt.vbmetaBytes,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_b: bootBImage, vendor_boot_b: vendorBootBImage },
    expectedPartitions: ["boot_b", "vendor_boot_b"],
  });

  if (!verifyVbmetaA.ok || !verifyVbmetaB.ok) {
    throw new SecureBootAvbError(
      "ERR_AVB_POSITIVE_CONTROL_FAILED",
      `AVB 2.0 positive verification failed: vbmeta_a=${verifyVbmetaA.ok ? "ok" : verifyVbmetaA.detail}; vbmeta_b=${verifyVbmetaB.ok ? "ok" : verifyVbmetaB.detail}`,
    );
  }

  // Deterministic A/B failover state machine:
  // Active slot a (tries_remaining=3) -> fails 3->2->1->0 -> atomic failover to slot b -> mark_boot_successful
  let abMeta = sealAwaiAbMetadata(abMetadataPart.guid, [
    { slot: "a", priority: 15, triesRemaining: 3, successfulBoot: false, verityCorrupted: false },
    { slot: "b", priority: 14, triesRemaining: 3, successfulBoot: true, verityCorrupted: false },
  ]);

  let currentRollback = initialStoredRollback;
  let bootAttempts = 0;
  let failoverCount = 0;
  const transitions: AbTransitionStep[] = [];

  for (let attempt = 1; attempt <= 3; attempt++) {
    const sel = selectActiveSlotFromMetadata(abMeta);
    if (!sel.ok || sel.selectedSlot !== "a") {
      throw new SecureBootAvbError(
        "ERR_AB_UNEXPECTED_SELECTION",
        `Attempt ${attempt}: expected active slot 'a', got ${sel.ok ? sel.selectedSlot : sel.detail}`,
      );
    }
    bootAttempts += 1;
    abMeta = recordFailedBootAttempt(abMeta, "a");
    transitions.push({
      step: attempt,
      event: `slot_a_failed_boot_decrement_${4 - attempt}_to_${3 - attempt}`,
      selectedSlot: "a",
      slotATriesRemaining: abMeta.slots[0].triesRemaining,
      slotASuccessfulBoot: abMeta.slots[0].successfulBoot,
      slotBTriesRemaining: abMeta.slots[1].triesRemaining,
      slotBSuccessfulBoot: abMeta.slots[1].successfulBoot,
      failoverTriggered: false,
      storedRollbackIndex: currentRollback.toString(),
      metadataCrc32Hex: abMeta.crc32Hex,
    });
  }

  // Step 4: slot a exhausted (triesRemaining === 0), atomic failover selects slot b
  const failoverSel = selectActiveSlotFromMetadata(abMeta);
  if (!failoverSel.ok || failoverSel.selectedSlot !== "b" || !failoverSel.fallbackTriggered) {
    throw new SecureBootAvbError(
      "ERR_AB_FAILOVER_FAILED",
      `Expected atomic failover to slot 'b' after slot 'a' exhaustion.`,
    );
  }
  bootAttempts += 1;
  failoverCount += 1;
  transitions.push({
    step: 4,
    event: "atomic_failover_select_slot_b",
    selectedSlot: failoverSel.selectedSlot,
    slotATriesRemaining: abMeta.slots[0].triesRemaining,
    slotASuccessfulBoot: abMeta.slots[0].successfulBoot,
    slotBTriesRemaining: abMeta.slots[1].triesRemaining,
    slotBSuccessfulBoot: abMeta.slots[1].successfulBoot,
    failoverTriggered: true,
    storedRollbackIndex: currentRollback.toString(),
    metadataCrc32Hex: abMeta.crc32Hex,
  });

  // Step 5: authenticate vbmeta_b, promote monotonic rollback index (42 -> 43), mark_boot_successful("b"), seal awai_boot_state
  const postFailoverVerifyB = verifySignedAvbVbmetaImage({
    slot: "b",
    vbmetaBytes: vbmetaBBuilt.vbmetaBytes,
    storedRollbackIndex: currentRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_b: bootBImage, vendor_boot_b: vendorBootBImage },
    expectedPartitions: ["boot_b", "vendor_boot_b"],
  });
  if (!postFailoverVerifyB.ok) {
    throw new SecureBootAvbError(
      "ERR_AVB_FAILOVER_VERIFY_FAILED",
      `Post-failover vbmeta_b verification failed: ${postFailoverVerifyB.detail}`,
    );
  }
  currentRollback = BigInt(postFailoverVerifyB.rollbackIndex);
  abMeta = markBootSuccessful(abMeta, "b");
  const postSuccessSel = selectActiveSlotFromMetadata(abMeta);
  const markBootSuccessfulVerified =
    postSuccessSel.ok &&
    postSuccessSel.selectedSlot === "b" &&
    !postSuccessSel.fallbackTriggered &&
    abMeta.slots[1].successfulBoot === true &&
    abMeta.slots[1].priority === 15 &&
    verifyAwaiAbMetadataCrc(abMeta);

  transitions.push({
    step: 5,
    event: "slot_b_mark_boot_successful_and_seal_boot_state",
    selectedSlot: "b",
    slotATriesRemaining: abMeta.slots[0].triesRemaining,
    slotASuccessfulBoot: abMeta.slots[0].successfulBoot,
    slotBTriesRemaining: abMeta.slots[1].triesRemaining,
    slotBSuccessfulBoot: abMeta.slots[1].successfulBoot,
    failoverTriggered: false,
    storedRollbackIndex: currentRollback.toString(),
    metadataCrc32Hex: abMeta.crc32Hex,
  });

  const bootStateRecord = sealAwaiBootState(
    {
      schema: "aiueos.awai-boot-state.v1",
      partitionName: "awai_boot_state",
      partitionGuid: bootStatePart.guid,
      activeSlot: "b",
      storedRollbackIndex: currentRollback.toString(),
      bootAttempts,
      failoverCount,
      lastVerifiedVbmetaDigest: postFailoverVerifyB.vbmetaSha256,
    },
    keyring.bootStateSealKey,
  );
  const bootStateSealVerified = verifyAwaiBootStateSeal(
    bootStateRecord,
    keyring.bootStateSealKey.publicKey,
    keyring.bootStateSealKey.spkiSha256,
  );

  // Negative controls for Pillar B
  // 1. Rollback downgrade (slot a rollback=42 rejected after storedRollbackIndex advanced to 43)
  const negRollbackDowngrade = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmetaABuilt.vbmetaBytes,
    storedRollbackIndex: currentRollback, // 43n > 42n
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_a: bootAImage, vendor_boot_a: vendorBootAImage },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });

  // 2. Tampered boot_a digest
  const tamperedBootA = Buffer.from(bootAImage);
  tamperedBootA[0] ^= 0x01;
  const negTamperedBootA = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: vbmetaABuilt.vbmetaBytes,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_a: tamperedBootA, vendor_boot_a: vendorBootAImage },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });

  // 3. Tampered vendor_boot_b digest
  const tamperedVendorBootB = Buffer.from(vendorBootBImage);
  tamperedVendorBootB[tamperedVendorBootB.length - 1] ^= 0x80;
  const negTamperedVendorBootB = verifySignedAvbVbmetaImage({
    slot: "b",
    vbmetaBytes: vbmetaBBuilt.vbmetaBytes,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_b: bootBImage, vendor_boot_b: tamperedVendorBootB },
    expectedPartitions: ["boot_b", "vendor_boot_b"],
  });

  // 4. Forged vbmeta_a RSA-2048 signature
  const forgedVbmetaA = new Uint8Array(vbmetaABuilt.vbmetaBytes);
  forgedVbmetaA[AVB_VBMETA_HEADER_SIZE + 32] ^= 0xff;
  const negForgedVbmetaSig = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: forgedVbmetaA,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_a: bootAImage, vendor_boot_a: vendorBootAImage },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });

  // 5. Verification disabled flag rejected
  const disabledFlagVbmeta = buildSignedAvbVbmetaImage({
    slot: "a",
    rollbackIndex: 44n,
    flags: AVB_FLAGS_VERIFICATION_DISABLED,
    signingKey: keyring.avbRootKey,
    partitions: [
      { partitionName: "boot_a", imageBytes: bootAImage, salt: Buffer.from("aiueos-salt-boot-a", "utf8") },
      {
        partitionName: "vendor_boot_a",
        imageBytes: vendorBootAImage,
        salt: Buffer.from("aiueos-salt-vendor-boot-a", "utf8"),
      },
    ],
  });
  const negVerificationDisabled = verifySignedAvbVbmetaImage({
    slot: "a",
    vbmetaBytes: disabledFlagVbmeta.vbmetaBytes,
    storedRollbackIndex: initialStoredRollback,
    trustedAvbKey: avbSignerPub,
    partitionImages: { boot_a: bootAImage, vendor_boot_a: vendorBootAImage },
    expectedPartitions: ["boot_a", "vendor_boot_a"],
  });

  // 6. Both slots exhausted rejected
  const exhaustedMeta = sealAwaiAbMetadata(abMetadataPart.guid, [
    { slot: "a", priority: 15, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
    { slot: "b", priority: 14, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
  ]);
  const negExhaustedSlots = selectActiveSlotFromMetadata(exhaustedMeta);

  const avbNegativeControls = {
    rollbackDowngradeRejected:
      !negRollbackDowngrade.ok && negRollbackDowngrade.errorCode === "ERR_AVB_ROLLBACK_DOWNGRADE",
    tamperedBootADigestRejected:
      !negTamperedBootA.ok && negTamperedBootA.errorCode === "ERR_AVB_PARTITION_DIGEST_MISMATCH",
    tamperedVendorBootBDigestRejected:
      !negTamperedVendorBootB.ok &&
      negTamperedVendorBootB.errorCode === "ERR_AVB_PARTITION_DIGEST_MISMATCH",
    forgedVbmetaSignatureRejected:
      !negForgedVbmetaSig.ok && negForgedVbmetaSig.errorCode === "ERR_AVB_INVALID_SIGNATURE",
    verificationDisabledFlagRejected:
      !negVerificationDisabled.ok &&
      negVerificationDisabled.errorCode === "ERR_AVB_VERIFICATION_DISABLED",
    exhaustedSlotsRejected:
      !negExhaustedSlots.ok && negExhaustedSlots.errorCode === "ERR_NO_BOOTABLE_SLOT",
  };

  // =========================================================================
  // Pillar C: ADR-0093 Credential Card & Green-Cross (ADR-2608130100) Gate
  // =========================================================================
  const verifyAction = "boot/verify-signed-images";
  const all5Grants: Record<GreenCrossGrantLayer, ReadonlySet<string>> = {
    hardwareProfilePolicy: new Set([verifyAction, "credential-card/export-private-key"]),
    uefiSecureBootPolicy: new Set([verifyAction, "credential-card/export-private-key"]),
    avbVerifiedBootPolicy: new Set([verifyAction, "credential-card/export-private-key"]),
    greenCrossEgressPolicy: new Set([verifyAction, "credential-card/export-private-key"]),
    kotobaGrantPolicy: new Set([verifyAction, "credential-card/export-private-key"]),
  };

  const gcAdmit = evaluateFiveWayGreenCrossGate({
    action: verifyAction,
    egress: "off",
    unreviewedFallbackAllowed: false,
    grants: all5Grants,
  });

  const gcMissingLayer = evaluateFiveWayGreenCrossGate({
    action: verifyAction,
    egress: "off",
    unreviewedFallbackAllowed: false,
    grants: {
      ...all5Grants,
      kotobaGrantPolicy: new Set<string>(),
    },
  });

  const gcEgressOn = evaluateFiveWayGreenCrossGate({
    action: verifyAction,
    egress: "on",
    unreviewedFallbackAllowed: false,
    grants: all5Grants,
  });

  const gcUnreviewedFallback = evaluateFiveWayGreenCrossGate({
    action: verifyAction,
    egress: "off",
    unreviewedFallbackAllowed: true,
    grants: all5Grants,
  });

  const gcCredExport = evaluateFiveWayGreenCrossGate({
    action: "credential-card/export-private-key",
    egress: "off",
    unreviewedFallbackAllowed: false,
    grants: all5Grants,
  });

  // Ephemeral Ed25519 Credential Card custody attestation (only SPKI SHA-256 + boolean leaves memory)
  const custodyStatementBytes = encodeDagCbor({
    schema: "aiueos.adr0093.custody-attestation.v1",
    cardId: keyring.credentialCardKey.keyId,
    egress: "off",
    nonExportable: true,
    grantLayerCount: GREEN_CROSS_GRANT_LAYERS.length,
    manifestCid: manifest.manifestCid,
  });
  const custodySig = signCanonicalBytes(
    "ed25519",
    custodyStatementBytes,
    keyring.credentialCardKey.privateKey,
  );
  const custodyAttestationVerified = verifyCanonicalBytes(
    "ed25519",
    custodyStatementBytes,
    keyring.credentialCardKey.publicKey,
    custodySig,
  );

  // Self-test the zero-secret receipt guard with synthetic negative fixtures (constructed at runtime, never emitted)
  let syntheticPemLeakRejected = false;
  try {
    const syntheticHeader = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
    assertNoSecretMaterialInReceipt({ testLeak: syntheticHeader });
  } catch (err) {
    syntheticPemLeakRejected =
      err instanceof SecureBootAvbError && err.code === "ERR_ADR0093_SECRET_LEAK_DETECTED";
  }

  let syntheticTokenLeakRejected = false;
  try {
    const syntheticToken = `ghp_${"A1b2C3d4E5f6G7h8I9j0K1l2"}`;
    assertNoSecretMaterialInReceipt({ testLeak: syntheticToken });
  } catch (err) {
    syntheticTokenLeakRejected =
      err instanceof SecureBootAvbError && err.code === "ERR_ADR0093_SECRET_LEAK_DETECTED";
  }

  // =========================================================================
  // Assemble Receipt, Verify Anti-Conflation, Zero-Secret Scan & Seal CIDv1
  // =========================================================================
  const evidenceGate = {
    evidenceLevel,
    physicalScorePct: 0 as const,
    strictHardwareVerified: false as const,
    physicalAcceptanceClaimed: false as const,
    requiresOwnerPhysicalGate: true as const,
  };
  assertNoPhysicalPromotion(evidenceGate);

  const positiveChecks = [
    sbPositiveDbV2.ok,
    sbPositiveDbV1.ok,
    verifyVbmetaA.ok,
    verifyVbmetaB.ok,
    markBootSuccessfulVerified,
    bootStateSealVerified,
    gcAdmit.ok,
    custodyAttestationVerified,
  ];
  const negativeChecks = [
    ...Object.values(uefiNegativeControls),
    ...Object.values(avbNegativeControls),
    !gcMissingLayer.ok && gcMissingLayer.errorCode === "ERR_GRANT_5WAY_INTERSECTION_DENY",
    !gcEgressOn.ok && gcEgressOn.errorCode === "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
    !gcUnreviewedFallback.ok &&
      gcUnreviewedFallback.errorCode === "ERR_GREEN_CROSS_UNREVIEWED_FALLBACK",
    !gcCredExport.ok && gcCredExport.errorCode === "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
    syntheticPemLeakRejected,
    syntheticTokenLeakRejected,
  ];

  const allPositiveControlsPassed = positiveChecks.every(Boolean);
  const allNegativeControlsPassed = negativeChecks.every(Boolean);
  const totalChecks = positiveChecks.length + negativeChecks.length;
  const totalChecksPassed =
    positiveChecks.filter(Boolean).length + negativeChecks.filter(Boolean).length;

  if (!allPositiveControlsPassed || !allNegativeControlsPassed) {
    throw new SecureBootAvbError(
      "ERR_VERIFICATION_SUITE_FAILED",
      `Verification checks failed (${totalChecksPassed}/${totalChecks} passed).`,
    );
  }

  const payload: SecureBootAvbReceiptPayload = {
    schema: RECEIPT_SCHEMA,
    cidType: RECEIPT_CID_TYPE,
    ...evidenceGate,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    adrRefs: ["ADR-0093", "ADR-2608130100", "ADR-0011", "ADR-0026-D18"],
    crossVerification: {
      distributionId: bundle.profile.id,
      hardwareSpecId: bundle.hardware.id,
      manifestCid: manifest.manifestCid,
      profileSha256: bundle.profileSha256,
      hardwareSha256: bundle.hardwareSha256,
    },
    uefiSecureBoot: {
      verified: true,
      keyHierarchy: [...EXPECTED_SECURE_BOOT_KEYS],
      certNamingPrefix: bundle.hardware.firmware.secureBoot.certNamingPrefix,
      keyClass: bundle.hardware.firmware.secureBoot.keyClass,
      algorithmsExercised: ["rsa-sha256", "ed25519"],
      publicKeys: [
        toPublicKeySummary(keyring.pkV1),
        toPublicKeySummary(keyring.kekV1),
        toPublicKeySummary(keyring.dbV1),
        toPublicKeySummary(keyring.dbV2),
      ],
      verifiedImages: [
        {
          imagePath: manifestDbV2.imagePath,
          imageFormat: manifestDbV2.imageFormat,
          imageByteLength: manifestDbV2.imageByteLength,
          imageSha256: manifestDbV2.imageSha256,
          signerKeyId: manifestDbV2.signerKeyId,
          signerTier: manifestDbV2.signerTier,
          signerSpkiSha256: manifestDbV2.signerSpkiSha256,
          signatureVerified: sbPositiveDbV2.ok,
        },
        {
          imagePath: manifestDbV1.imagePath,
          imageFormat: manifestDbV1.imageFormat,
          imageByteLength: manifestDbV1.imageByteLength,
          imageSha256: manifestDbV1.imageSha256,
          signerKeyId: manifestDbV1.signerKeyId,
          signerTier: manifestDbV1.signerTier,
          signerSpkiSha256: manifestDbV1.signerSpkiSha256,
          signatureVerified: sbPositiveDbV1.ok,
        },
      ],
      negativeControls: uefiNegativeControls,
    },
    avb2AndAbFailover: {
      verified: true,
      boundGptPartitions: boundAbPartitions,
      avbSignerPublicKey: avbSignerPub,
      bootStateSealPublicKey: toPublicKeySummary(keyring.bootStateSealKey),
      vbmetaA: {
        verified: verifyVbmetaA.ok,
        rollbackIndex: verifyVbmetaA.rollbackIndex,
        vbmetaSha256: verifyVbmetaA.vbmetaSha256,
        partitionsVerified: verifyVbmetaA.descriptors.map((d) => d.partitionName),
      },
      vbmetaB: {
        verified: verifyVbmetaB.ok,
        rollbackIndex: verifyVbmetaB.rollbackIndex,
        vbmetaSha256: verifyVbmetaB.vbmetaSha256,
        partitionsVerified: verifyVbmetaB.descriptors.map((d) => d.partitionName),
      },
      abStateMachine: {
        initialActiveSlot: "a",
        initialTriesRemaining: 3,
        finalActiveSlot: "b",
        failoverCount,
        markBootSuccessfulVerified,
        finalStoredRollbackIndex: currentRollback.toString(),
        finalMetadataCrc32Hex: abMeta.crc32Hex,
        bootStateSealVerified,
        transitions,
      },
      negativeControls: avbNegativeControls,
    },
    credentialCardAndGreenCross: {
      verified: true,
      adrRefs: ["ADR-0093", "ADR-2608130100"],
      egress: "off",
      unreviewedFallbackAllowed: false,
      grantLayers: [...GREEN_CROSS_GRANT_LAYERS],
      credentialCardCustody: {
        cardId: keyring.credentialCardKey.keyId,
        algorithm: "ed25519",
        spkiSha256: keyring.credentialCardKey.spkiSha256,
        fingerprint: keyring.credentialCardKey.fingerprint,
        privateKeyExportable: false,
        attestationVerified: custodyAttestationVerified,
      },
      fiveWayGrantChecks: {
        admittedReadonlyVerifyAction: gcAdmit.ok,
        deniedMissingLayerAction:
          !gcMissingLayer.ok && gcMissingLayer.errorCode === "ERR_GRANT_5WAY_INTERSECTION_DENY",
        deniedEgressOnPolicy:
          !gcEgressOn.ok && gcEgressOn.errorCode === "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
        deniedUnreviewedFallback:
          !gcUnreviewedFallback.ok &&
          gcUnreviewedFallback.errorCode === "ERR_GREEN_CROSS_UNREVIEWED_FALLBACK",
        deniedCredentialExportDespiteAll5Grants:
          !gcCredExport.ok &&
          gcCredExport.errorCode === "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
      },
      zeroSecretReceiptGuard: {
        syntheticPemLeakRejected,
        syntheticTokenLeakRejected,
        finalReceiptClean: true,
      },
    },
    summary: {
      allPositiveControlsPassed,
      allNegativeControlsPassed,
      totalChecksPassed,
      totalChecks,
      zeroPrivateKeyMaterialConfirmed: true,
    },
    note: `Cryptographic verification (${evidenceLevel}) of 7735HS UEFI Secure Boot 4-tier trust chain (PK-v1->KEK-v1->db-v1/db-v2 + dbx), AVB 2.0 vbmeta_a/b RSA-2048 + SHA-256 descriptors, deterministic A/B failover (3->2->1->0->slot b mark_boot_successful + Ed25519 awai_boot_state), and ADR-0093/ADR-2608130100 Green-Cross 5-way custody gate. Strictly physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296).`,
  };

  // Seal canonical DAG-CBOR CIDv1
  const canonicalPayload = buildCanonicalPayloadForCid(payload);
  const { cid, sha256Hex: dagCborSha256, cborBytes } = computeDagCborCidV1(
    canonicalPayload as unknown as DagCborValue,
  );

  const output: SecureBootAvbReceiptOutput = {
    receiptCid: cid,
    receiptCidType: RECEIPT_CID_TYPE,
    dagCborSha256,
    dagCborByteLength: cborBytes.length,
    ...canonicalPayload,
  };

  // Final fail-closed ADR-0093 zero-secret assertion before emitting receipt
  assertNoSecretMaterialInReceipt(output);
  return output;
}

export function verifySecureBootAvbReceipt(
  receipt: SecureBootAvbReceiptOutput,
  options: { repoRoot?: string } = {},
): { verified: true; receiptCid: string; dagCborSha256: string } {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== RECEIPT_SCHEMA) {
    throw new SecureBootAvbError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  // 1. ADR-0093 zero-secret scan
  assertNoSecretMaterialInReceipt(receipt);

  // 2. KOTOBA-296 anti-conflation gate
  assertNoPhysicalPromotion({
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
  });

  // 3. No Linux VM / no Otehon fallback invariants
  assertNoOtehonFallback({
    noAospRuntimeFallback: receipt.noAospRuntimeFallback,
    runtimeFallbackToLineageOs: receipt.runtimeFallbackToLineageOs,
  });
  assertNoLinuxVmPremise({
    vmKind: receipt.vmKind,
    noLinuxVmPremise: receipt.noLinuxVmPremise,
  });

  // 4. Recompute DAG-CBOR CIDv1 to detect any post-seal tamper
  const canonicalPayload = buildCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonicalPayload as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new SecureBootAvbError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Receipt DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  // 5. Cross-check repo profile, hardware spec, and manifest CID bindings
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const manifest = build7735hsP5Manifest({ repoRoot });
  if (
    receipt.crossVerification.profileSha256 !== bundle.profileSha256 ||
    receipt.crossVerification.hardwareSha256 !== bundle.hardwareSha256 ||
    receipt.crossVerification.manifestCid !== manifest.manifestCid
  ) {
    throw new SecureBootAvbError(
      "ERR_RECEIPT_CROSS_BINDING_MISMATCH",
      "Receipt profile/hardware/manifest CID bindings do not match canonical 7735HS repo sources.",
    );
  }

  // 6. Verify all summary controls passed
  if (
    !receipt.uefiSecureBoot.verified ||
    !receipt.avb2AndAbFailover.verified ||
    !receipt.credentialCardAndGreenCross.verified ||
    receipt.credentialCardAndGreenCross.egress !== "off" ||
    receipt.credentialCardAndGreenCross.credentialCardCustody.privateKeyExportable !== false ||
    !receipt.summary.allPositiveControlsPassed ||
    !receipt.summary.allNegativeControlsPassed
  ) {
    throw new SecureBootAvbError(
      "ERR_RECEIPT_INCOMPLETE_VERIFICATION",
      "Receipt does not confirm all Secure Boot, AVB 2.0, A/B failover, and Green-Cross custody checks passed.",
    );
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parsing & Entrypoint
// ---------------------------------------------------------------------------

function isRetiredLinuxVmValue(val: string): boolean {
  const lower = val.toLowerCase();
  return RETIRED_LINUX_VM_TOKENS.some((tok) => lower.includes(tok));
}

function isForbiddenPhysicalHost(val: string): boolean {
  const lower = val.toLowerCase();
  return FORBIDDEN_PHYSICAL_HOST_TOKENS.some((tok) => lower.includes(tok));
}

export function parseSecureBootAvbCliArgs(argv: string[]): ParsedCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new SecureBootAvbError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val)) {
        throw new SecureBootAvbError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted.`,
        );
      }
      if (val !== "awai-vm-android") {
        throw new SecureBootAvbError(
          "ERR_UNKNOWN_FLAG",
          `Unsupported --vm-kind=${val}: only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new SecureBootAvbError(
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
      throw new SecureBootAvbError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 strictly forbids promoting crypto-sim/QEMU verification to physical acceptance or bypassing requiresOwnerPhysicalGate.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (!Number.isFinite(num) || num !== 0) {
        throw new SecureBootAvbError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain 0 (KOTOBA-296).`,
        );
      }
    }
    if (token === "--allow-egress" || token.startsWith("--allow-egress=")) {
      throw new SecureBootAvbError(
        "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
        "Green-Cross (ADR-2608130100) requires egress='off'.",
      );
    }
    if (token === "--egress" || token.startsWith("--egress=")) {
      const val = token.includes("=") ? token.slice("--egress=".length) : (argv[i + 1] ?? "");
      if (val !== "off") {
        throw new SecureBootAvbError(
          "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
          `Rejected --egress=${val}: Green-Cross (ADR-2608130100) requires egress='off'.`,
        );
      }
    }
    if (token === "--export-private-key" || token.startsWith("--export-private-key=")) {
      throw new SecureBootAvbError(
        "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
        "ADR-0093 strictly forbids exporting private keys from Credential Cards or ephemeral signers.",
      );
    }
    if (isForbiddenPhysicalHost(token)) {
      throw new SecureBootAvbError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical reference host: ${token}.`,
      );
    }
  }

  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        "dry-run": { type: "boolean", default: false },
        out: { type: "string" },
        verify: { type: "string" },
        "evidence-level": { type: "string", default: "crypto-sim" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
        egress: { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SecureBootAvbError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const evidenceLevelRaw = parsed.values["evidence-level"];
  if (evidenceLevelRaw !== "crypto-sim" && evidenceLevelRaw !== "qemu") {
    throw new SecureBootAvbError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `Unsupported --evidence-level=${String(evidenceLevelRaw)}; only 'crypto-sim' or 'qemu' is permitted.`,
    );
  }

  return {
    dryRun: Boolean(parsed.values["dry-run"]),
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
    evidenceLevel: evidenceLevelRaw,
  };
}

export function runSecureBootAvbCli(
  argv: string[],
  options: RunVerifierOptions = {},
): SecureBootAvbReceiptOutput | { verified: true; receiptCid: string; dagCborSha256: string } {
  const cli = parseSecureBootAvbCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    assertNoSecretMaterialInReceipt(raw);
    const receipt = JSON.parse(raw) as SecureBootAvbReceiptOutput;
    return verifySecureBootAvbReceipt(receipt, { repoRoot });
  }

  const output = run7735hsSecureBootAvbVerification({
    repoRoot,
    keyring: options.keyring,
    evidenceLevel: cli.evidenceLevel,
  });

  if (cli.outPath && !cli.dryRun) {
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
  try {
    const result = runSecureBootAvbCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof SecureBootAvbError) {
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
  }
}
