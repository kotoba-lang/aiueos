import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import {
  computeDagCborCidV1,
  type DagCborValue,
} from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  CANONICAL_LINEAGE24_VERIFICATION_SURFACES,
  EXPECTED_LOGICAL_SECTOR_BYTES,
  EXPECTED_PHYSICAL_SECTOR_BYTES,
} from "./build-7735hs-p5-manifest.mts";
import {
  assertLogicalSector512e,
  assertNoLinuxVmPremise,
  assertNoOtehonFallback,
  loadAndValidateDistributionProfile,
} from "./p5-7735hs-accept.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";

// ---------------------------------------------------------------------------
// Constants, Surface Classifications & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const GAP_CLOSURE_RECEIPT_SCHEMA =
  "aiueos.7735hs-lineageos24-gap-closure-receipt.v1" as const;
export const GAP_CLOSURE_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-lineageos24-gap-closure-receipt" as const;

export const CLOSED_LINEAGE24_GAP_SURFACE_IDS = [
  "L0.4-ram-live-initramfs-boot",
  "L2.3-dm-verity-super-ro",
  "L2.4-userdata-fscrypt-awai-wnfs",
  "L6.3-art-kotoba-isolation-boundary",
  "L7.1-surfaceflinger-wayland-hwc",
  "L7.3-clipboard-dnd-a11y-scaling",
  "L8.1-ams-wms-window-lifecycle",
  "L8.3-lineage-sdk-trust-privacy",
  "L8.4-seedvault-lineage-updater",
  "L9.2-itonami-store-signed-cid",
  "L9.3-manimani-bots-workspace",
] as const;

export const REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS = [
  "L7.2-input-kbd-pointer-ime-jp",
  "L9.1-awai-home-meiji-shell",
  "L9.4-browser-cssom-dapp-launch",
] as const;

export const PHYSICAL_ONLY_SURFACE_IDS = [
  "L3.2-yellow-carp-12-blobs-firmware",
  "L3.3-rdna2-kms-drm-vulkan-output",
  "L4.1-realtek-r8169-physical-nic",
  "L4.2-intel-e1000e-igc-nic",
  "L8.2-pms-ims-power-connectivity",
] as const;

export type ClosedGapSurfaceId = (typeof CLOSED_LINEAGE24_GAP_SURFACE_IDS)[number];

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export class Lineageos24GapVerifierError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "Lineageos24GapVerifierError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Interfaces & Types (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export interface DeterministicEd25519Signer {
  readonly keyId: string;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly spkiDer: Buffer;
  readonly spkiSha256: string;
  readonly fingerprint: string;
}

export interface GapVectorCheckResult {
  checkId: string;
  kind: "positive" | "negative";
  expectedDecision: "admit" | "refuse";
  actualDecision: "admit" | "refuse";
  passed: boolean;
  errorCode: string | null;
  detail: string;
}

export interface SurfaceGapVerificationResult {
  surfaceId: ClosedGapSurfaceId;
  layer: string;
  contractFamily: string;
  passed: boolean;
  positiveCount: number;
  negativeCount: number;
  passedCount: number;
  totalCount: number;
  artifactDigests: Record<string, string>;
  checks: GapVectorCheckResult[];
  countsTowardPhysicalP5Score: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface Lineageos24GapClosurePayload {
  schema: typeof GAP_CLOSURE_RECEIPT_SCHEMA;
  cidType: typeof GAP_CLOSURE_RECEIPT_CID_TYPE;
  mode: "dry-run" | "seal";
  evidenceLevel: "protocol-verifier";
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
  crossVerification: {
    manifestCid: string;
    profileSha256: string;
    hardwareSha256: string;
  };
  closedSurfaceIds: string[];
  remainingPreHardwareGapSurfaceIds: string[];
  preservedPhysicalOnlySurfaceIds: string[];
  surfaceResults: SurfaceGapVerificationResult[];
  summary: {
    allClosedSurfacesPassed: true;
    closedGapSurfaceCount: number;
    remainingPreHardwareGapCount: number;
    preservedPhysicalOnlyCount: number;
    totalPositiveChecks: number;
    totalNegativeChecks: number;
    totalChecksPassed: number;
    totalChecks: number;
    zeroPrivateKeyMaterialConfirmed: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface Lineageos24GapClosureReceiptOutput extends Lineageos24GapClosurePayload {
  receiptCid: string;
  receiptCidType: typeof GAP_CLOSURE_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface RunGapVerifierOptions {
  repoRoot?: string;
  dryRun?: boolean;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedGapVerifierCliArgs {
  dryRun: boolean;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// Low-Level Cryptographic & Checksum Primitives
// ---------------------------------------------------------------------------

function sha256Bytes(data: Uint8Array): Buffer {
  return createHash("sha256").update(data).digest();
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function computeAdler32(data: Uint8Array): number {
  const MOD = 65521;
  let a = 1;
  let b = 0;
  for (let i = 0; i < data.length; i++) {
    a = (a + data[i]) % MOD;
    b = (b + a) % MOD;
  }
  return ((b << 16) | a) >>> 0;
}

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export function computeIeeeCrc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC32_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function deriveDeterministicEd25519Signer(label: string): DeterministicEd25519Signer {
  const seed = sha256Bytes(Buffer.from(`aiueos-lineageos24-gap-signer-v1:${label}`, "utf8"));
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  const spkiDer = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const spkiSha256 = sha256Hex(spkiDer);
  return {
    keyId: label,
    publicKey,
    privateKey,
    spkiDer,
    spkiSha256,
    fingerprint: spkiSha256.slice(0, 16),
  };
}

function ed25519Sign(data: Uint8Array, signer: DeterministicEd25519Signer): Buffer {
  return cryptoSign(null, data, signer.privateKey);
}

function ed25519Verify(data: Uint8Array, spkiDer: Buffer, sig: Uint8Array): boolean {
  const pubKey = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
  return cryptoVerify(null, data, pubKey, sig);
}

function runPositiveCheck(
  checkId: string,
  fn: () => string,
): GapVectorCheckResult {
  try {
    const detail = fn();
    return {
      checkId,
      kind: "positive",
      expectedDecision: "admit",
      actualDecision: "admit",
      passed: true,
      errorCode: null,
      detail,
    };
  } catch (err) {
    const code =
      err instanceof Lineageos24GapVerifierError ? err.code : "ERR_UNEXPECTED_POSITIVE_FAILURE";
    const msg = err instanceof Error ? err.message : String(err);
    return {
      checkId,
      kind: "positive",
      expectedDecision: "admit",
      actualDecision: "refuse",
      passed: false,
      errorCode: code,
      detail: `Unexpected refusal: ${msg}`,
    };
  }
}

function runNegativeCheck(
  checkId: string,
  expectedErrorCode: string,
  fn: () => unknown,
): GapVectorCheckResult {
  try {
    fn();
    return {
      checkId,
      kind: "negative",
      expectedDecision: "refuse",
      actualDecision: "admit",
      passed: false,
      errorCode: null,
      detail: `FAIL-OPEN VIOLATION: expected ${expectedErrorCode}, but input was admitted.`,
    };
  } catch (err) {
    const actualCode =
      err instanceof Lineageos24GapVerifierError ? err.code : "ERR_WRONG_ERROR_TYPE";
    const msg = err instanceof Error ? err.message : String(err);
    const passed = actualCode === expectedErrorCode;
    return {
      checkId,
      kind: "negative",
      expectedDecision: "refuse",
      actualDecision: "refuse",
      passed,
      errorCode: actualCode,
      detail: passed
        ? `Rejected fail-closed with ${actualCode}: ${msg}`
        : `Expected ${expectedErrorCode}, got ${actualCode}: ${msg}`,
    };
  }
}

function summarizeSurfaceChecks(
  surfaceId: ClosedGapSurfaceId,
  layer: string,
  contractFamily: string,
  checks: GapVectorCheckResult[],
  artifactDigests: Record<string, string>,
): SurfaceGapVerificationResult {
  const positiveCount = checks.filter((c) => c.kind === "positive").length;
  const negativeCount = checks.filter((c) => c.kind === "negative").length;
  const passedCount = checks.filter((c) => c.passed).length;
  const passed = positiveCount > 0 && negativeCount > 0 && passedCount === checks.length;
  return {
    surfaceId,
    layer,
    contractFamily,
    passed,
    positiveCount,
    negativeCount,
    passedCount,
    totalCount: checks.length,
    artifactDigests,
    checks,
    countsTowardPhysicalP5Score: false,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ===========================================================================
// 1. L0.4: RAM-Live Initramfs (SVR4 newc CPIO), Bionic ELF64 ET_DYN linker64
//    Dynamic Table & W^X/RELRO, USB Second-Install Guard & Recovery Isolation
// ===========================================================================

export interface NewcCpioEntryInput {
  name: string;
  mode: number;
  uid?: number;
  gid?: number;
  data: Uint8Array;
}

export interface ParsedNewcCpioEntry {
  name: string;
  mode: number;
  uid: number;
  gid: number;
  size: number;
  sha256: string;
}

function pad4(n: number): number {
  return (4 - (n % 4)) % 4;
}

function hex8(n: number): string {
  return (n >>> 0).toString(16).padStart(8, "0");
}

export function buildNewcCpioArchive(entries: readonly NewcCpioEntryInput[]): Buffer {
  const parts: Buffer[] = [];
  let ino = 1;
  const allEntries: NewcCpioEntryInput[] = [
    ...entries,
    { name: "TRAILER!!!", mode: 0, uid: 0, gid: 0, data: new Uint8Array(0) },
  ];

  for (const entry of allEntries) {
    const nameBytes = Buffer.concat([Buffer.from(entry.name, "utf8"), Buffer.from([0])]);
    const dataBuf = Buffer.from(entry.data);
    const headerStr =
      "070701" +
      hex8(entry.name === "TRAILER!!!" ? 0 : ino++) +
      hex8(entry.mode) +
      hex8(entry.uid ?? 0) +
      hex8(entry.gid ?? 0) +
      hex8(1) +
      hex8(0) +
      hex8(dataBuf.length) +
      hex8(0) +
      hex8(0) +
      hex8(0) +
      hex8(0) +
      hex8(nameBytes.length) +
      hex8(0);
    const headerBuf = Buffer.from(headerStr, "ascii");
    const namePad = Buffer.alloc(pad4(headerBuf.length + nameBytes.length));
    const dataPad = Buffer.alloc(pad4(dataBuf.length));
    parts.push(headerBuf, nameBytes, namePad, dataBuf, dataPad);
  }
  return Buffer.concat(parts);
}

export function verifyNewcCpioInitramfs(
  archive: Uint8Array,
  requiredPaths: readonly string[],
): { entries: ParsedNewcCpioEntry[]; archiveSha256: string } {
  const buf = Buffer.from(archive);
  let offset = 0;
  const entries: ParsedNewcCpioEntry[] = [];
  let sawTrailer = false;

  while (offset + 110 <= buf.length) {
    const magic = buf.subarray(offset, offset + 6).toString("ascii");
    if (magic !== "070701") {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_BAD_MAGIC",
        `Expected SVR4 newc CPIO magic '070701' at offset ${offset}, got '${magic}'.`,
      );
    }
    const readHexField = (fieldIdx: number): number => {
      const start = offset + 6 + fieldIdx * 8;
      const raw = buf.subarray(start, start + 8).toString("ascii");
      if (!/^[0-9a-fA-F]{8}$/.test(raw)) {
        throw new Lineageos24GapVerifierError(
          "ERR_CPIO_CORRUPT_HEADER",
          `Invalid hex header field '${raw}' at offset ${start}.`,
        );
      }
      return parseInt(raw, 16) >>> 0;
    };

    const mode = readHexField(1);
    const uid = readHexField(2);
    const gid = readHexField(3);
    const fileSize = readHexField(6);
    const nameSize = readHexField(11);

    if (nameSize === 0 || offset + 110 + nameSize > buf.length) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_TRUNCATED",
        `CPIO entry name truncated at offset ${offset} (nameSize=${nameSize}).`,
      );
    }

    const nameRaw = buf.subarray(offset + 110, offset + 110 + nameSize);
    if (nameRaw[nameRaw.length - 1] !== 0) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_CORRUPT_HEADER",
        `CPIO entry name not NUL-terminated at offset ${offset}.`,
      );
    }
    const name = nameRaw.subarray(0, nameRaw.length - 1).toString("utf8");
    const afterName = offset + 110 + nameSize + pad4(110 + nameSize);
    if (afterName + fileSize > buf.length) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_TRUNCATED",
        `CPIO entry '${name}' payload truncated (need ${fileSize} bytes).`,
      );
    }
    const payload = buf.subarray(afterName, afterName + fileSize);
    offset = afterName + fileSize + pad4(fileSize);

    if (name === "TRAILER!!!") {
      sawTrailer = true;
      break;
    }

    // Security invariants: reject path traversal and setuid/setgid escalation in initramfs
    if (name.startsWith("/") || name.includes("..") || name.includes("\0")) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_PATH_TRAVERSAL",
        `Refused unsafe initramfs path '${name}'.`,
      );
    }
    if ((mode & 0o6000) !== 0) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_SETUID_FORBIDDEN",
        `Refused setuid/setgid mode 0o${mode.toString(8)} on initramfs entry '${name}'.`,
      );
    }

    entries.push({
      name,
      mode,
      uid,
      gid,
      size: fileSize,
      sha256: sha256Hex(payload),
    });
  }

  if (!sawTrailer) {
    throw new Lineageos24GapVerifierError(
      "ERR_CPIO_MISSING_TRAILER",
      "Initramfs CPIO archive ended without TRAILER!!! sentinel.",
    );
  }

  const names = new Set(entries.map((e) => e.name));
  for (const req of requiredPaths) {
    if (!names.has(req)) {
      throw new Lineageos24GapVerifierError(
        "ERR_CPIO_MISSING_REQUIRED_FILE",
        `Initramfs missing required RAM-live entry '${req}'.`,
      );
    }
  }

  return { entries, archiveSha256: sha256Hex(buf) };
}

// ELF64 ET_DYN Bionic linker64 constants
const ELF_PT_LOAD = 1;
const ELF_PT_DYNAMIC = 2;
const ELF_PT_GNU_STACK = 0x6474e551;
const ELF_PT_GNU_RELRO = 0x6474e552;
const ELF_PF_X = 0x1;
const ELF_PF_W = 0x2;
const ELF_PF_R = 0x4;
const ELF_ET_DYN = 3;
const ELF_EM_X86_64 = 62;
const ELF_EM_AARCH64 = 183;
const ELF_DT_NULL = 0n;
const ELF_DT_NEEDED = 1n;
const ELF_DT_STRTAB = 5n;
const ELF_DT_STRSZ = 10n;
const ELF_DT_SONAME = 14n;
const ELF_DT_BIND_NOW = 24n;
const ELF_DT_RUNPATH = 29n;

export interface Elf64BuildSpec {
  machine: "x86_64" | "aarch64";
  eType?: number;
  soname: string;
  needed: string[];
  runpath: string;
  bindNow?: boolean;
  includeRelro?: boolean;
  codeFlags?: number;
  dataFlags?: number;
  stackFlags?: number;
  pageAlign?: number;
}

export function buildElf64DynamicBinary(spec: Elf64BuildSpec): Buffer {
  const eType = spec.eType ?? ELF_ET_DYN;
  const eMachine = spec.machine === "x86_64" ? ELF_EM_X86_64 : ELF_EM_AARCH64;
  const pageAlign = spec.pageAlign ?? 4096;
  const includeRelro = spec.includeRelro ?? true;
  const bindNow = spec.bindNow ?? true;
  const codeFlags = spec.codeFlags ?? (ELF_PF_R | ELF_PF_X);
  const dataFlags = spec.dataFlags ?? (ELF_PF_R | ELF_PF_W);
  const stackFlags = spec.stackFlags ?? (ELF_PF_R | ELF_PF_W);

  // Build .dynstr table
  const strChunks: Buffer[] = [Buffer.from([0])];
  let strCursor = 1;
  const addStr = (s: string): number => {
    const off = strCursor;
    const b = Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])]);
    strChunks.push(b);
    strCursor += b.length;
    return off;
  };
  const sonameOff = addStr(spec.soname);
  const runpathOff = addStr(spec.runpath);
  const neededOffs = spec.needed.map((lib) => addStr(lib));
  const dynstrBuf = Buffer.concat(strChunks);

  // Layout offsets (4096-byte aligned segments for W^X page separation)
  const ehdrSize = 64;
  const phdrSize = 56;
  const phnum = includeRelro ? 5 : 4;
  const codeOff = 0x1000;
  const codeSize = 0x0200;
  const dataOff = 0x2000;
  const dynOff = dataOff;

  const dynEntries: Array<[bigint, bigint]> = [];
  for (const off of neededOffs) dynEntries.push([ELF_DT_NEEDED, BigInt(off)]);
  dynEntries.push([ELF_DT_SONAME, BigInt(sonameOff)]);
  dynEntries.push([ELF_DT_RUNPATH, BigInt(runpathOff)]);
  if (bindNow) dynEntries.push([ELF_DT_BIND_NOW, 0n]);
  const dynStrOffInFile = dynOff + (dynEntries.length + 3) * 16;
  dynEntries.push([ELF_DT_STRTAB, BigInt(dynStrOffInFile)]);
  dynEntries.push([ELF_DT_STRSZ, BigInt(dynstrBuf.length)]);
  dynEntries.push([ELF_DT_NULL, 0n]);

  const dynBytes = Buffer.alloc(dynEntries.length * 16);
  for (let i = 0; i < dynEntries.length; i++) {
    dynBytes.writeBigInt64LE(dynEntries[i][0], i * 16);
    dynBytes.writeBigUInt64LE(dynEntries[i][1], i * 16 + 8);
  }

  const totalSize = Math.max(0x3000, dynStrOffInFile + dynstrBuf.length + 64);
  const elf = Buffer.alloc(totalSize);

  // ELF64 Header (64 bytes)
  elf[0] = 0x7f;
  elf[1] = 0x45; // E
  elf[2] = 0x4c; // L
  elf[3] = 0x46; // F
  elf[4] = 2; // ELFCLASS64
  elf[5] = 1; // ELFDATA2LSB
  elf[6] = 1; // EV_CURRENT
  elf[7] = 0; // ELFOSABI_NONE
  elf.writeUInt16LE(eType, 16);
  elf.writeUInt16LE(eMachine, 18);
  elf.writeUInt32LE(1, 20); // e_version
  elf.writeBigUInt64LE(BigInt(codeOff), 24); // e_entry
  elf.writeBigUInt64LE(BigInt(ehdrSize), 32); // e_phoff
  elf.writeBigUInt64LE(0n, 40); // e_shoff
  elf.writeUInt32LE(0, 48); // e_flags
  elf.writeUInt16LE(ehdrSize, 52);
  elf.writeUInt16LE(phdrSize, 54);
  elf.writeUInt16LE(phnum, 56);

  const writePhdr = (
    idx: number,
    pType: number,
    pFlags: number,
    pOffset: number,
    pVaddr: number,
    pFilesz: number,
    pMemsz: number,
    pAlign: number,
  ): void => {
    const base = ehdrSize + idx * phdrSize;
    elf.writeUInt32LE(pType, base + 0);
    elf.writeUInt32LE(pFlags, base + 4);
    elf.writeBigUInt64LE(BigInt(pOffset), base + 8);
    elf.writeBigUInt64LE(BigInt(pVaddr), base + 16);
    elf.writeBigUInt64LE(BigInt(pVaddr), base + 24);
    elf.writeBigUInt64LE(BigInt(pFilesz), base + 32);
    elf.writeBigUInt64LE(BigInt(pMemsz), base + 40);
    elf.writeBigUInt64LE(BigInt(pAlign), base + 48);
  };

  let pIdx = 0;
  writePhdr(pIdx++, ELF_PT_LOAD, codeFlags, codeOff, codeOff, codeSize, codeSize, pageAlign);
  writePhdr(
    pIdx++,
    ELF_PT_LOAD,
    dataFlags,
    dataOff,
    dataOff,
    dynBytes.length + dynstrBuf.length,
    dynBytes.length + dynstrBuf.length,
    pageAlign,
  );
  writePhdr(pIdx++, ELF_PT_DYNAMIC, ELF_PF_R | ELF_PF_W, dynOff, dynOff, dynBytes.length, dynBytes.length, 8);
  writePhdr(pIdx++, ELF_PT_GNU_STACK, stackFlags, 0, 0, 0, 0, 16);
  if (includeRelro) {
    writePhdr(pIdx++, ELF_PT_GNU_RELRO, ELF_PF_R, dataOff, dataOff, dynBytes.length, dynBytes.length, 1);
  }

  // Write deterministic ret/nop code bytes & dynamic + dynstr sections
  elf.fill(0x90, codeOff, codeOff + codeSize - 1);
  elf[codeOff + codeSize - 1] = 0xc3;
  dynBytes.copy(elf, dynOff);
  dynstrBuf.copy(elf, dynStrOffInFile);

  return elf;
}

export function verifyElf64LinkerContract(elfBytes: Uint8Array): {
  machine: "x86_64" | "aarch64";
  soname: string;
  needed: string[];
  runpath: string;
  hasRelro: boolean;
  hasBindNow: boolean;
  elfSha256: string;
} {
  const buf = Buffer.from(elfBytes);
  if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    throw new Lineageos24GapVerifierError("ERR_ELF_BAD_MAGIC", "Invalid ELF64 magic bytes.");
  }
  if (buf[4] !== 2 || buf[5] !== 1) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_NOT_64LE",
      `Expected ELFCLASS64 little-endian, got class=${buf[4]} data=${buf[5]}.`,
    );
  }
  const eType = buf.readUInt16LE(16);
  if (eType !== ELF_ET_DYN) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_NOT_ET_DYN",
      `Bionic PIE/shared object requires ET_DYN (3), got ${eType}.`,
    );
  }
  const eMachine = buf.readUInt16LE(18);
  if (eMachine !== ELF_EM_X86_64 && eMachine !== ELF_EM_AARCH64) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_UNSUPPORTED_ARCH",
      `Unsupported ELF64 e_machine=${eMachine}; only x86_64 (62) or aarch64 (183) permitted.`,
    );
  }

  const phoff = Number(buf.readBigUInt64LE(32));
  const phentsize = buf.readUInt16LE(54);
  const phnum = buf.readUInt16LE(56);
  if (phentsize !== 56 || phnum === 0 || phoff + phentsize * phnum > buf.length) {
    throw new Lineageos24GapVerifierError("ERR_ELF_BAD_PHDR_TABLE", "ELF64 program header table invalid.");
  }

  let hasRelro = false;
  let hasGnuStack = false;
  let dynOffset = -1;
  let dynSize = 0;

  for (let i = 0; i < phnum; i++) {
    const base = phoff + i * phentsize;
    const pType = buf.readUInt32LE(base);
    const pFlags = buf.readUInt32LE(base + 4);
    const pOffset = Number(buf.readBigUInt64LE(base + 8));
    const pVaddr = Number(buf.readBigUInt64LE(base + 16));
    const pFilesz = Number(buf.readBigUInt64LE(base + 32));
    const pAlign = Number(buf.readBigUInt64LE(base + 48));

    if (pType === ELF_PT_LOAD) {
      if ((pFlags & ELF_PF_W) !== 0 && (pFlags & ELF_PF_X) !== 0) {
        throw new Lineageos24GapVerifierError(
          "ERR_ELF_WX_VIOLATION",
          `PT_LOAD segment ${i} violates strict W^X (PF_W|PF_X set: 0x${pFlags.toString(16)}).`,
        );
      }
      if (pAlign < 4096 || (pOffset % 4096) !== (pVaddr % 4096)) {
        throw new Lineageos24GapVerifierError(
          "ERR_ELF_SEGMENT_MISALIGNED",
          `PT_LOAD segment ${i} fails 4096-byte page alignment (align=${pAlign}, off=${pOffset}, vaddr=${pVaddr}).`,
        );
      }
    } else if (pType === ELF_PT_GNU_STACK) {
      hasGnuStack = true;
      if ((pFlags & ELF_PF_X) !== 0) {
        throw new Lineageos24GapVerifierError(
          "ERR_ELF_WX_VIOLATION",
          "PT_GNU_STACK marks stack executable (PF_X forbidden).",
        );
      }
    } else if (pType === ELF_PT_GNU_RELRO) {
      hasRelro = true;
    } else if (pType === ELF_PT_DYNAMIC) {
      dynOffset = pOffset;
      dynSize = pFilesz;
    }
  }

  if (!hasRelro || !hasGnuStack || dynOffset < 0) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_HARDENING_MISSING",
      `Missing mandatory Bionic hardening segments (relro=${hasRelro}, gnuStack=${hasGnuStack}, dynamic=${dynOffset >= 0}).`,
    );
  }

  // Parse PT_DYNAMIC entries
  const neededOffs: number[] = [];
  let sonameOff = -1;
  let runpathOff = -1;
  let strtabOff = -1;
  let strsz = 0;
  let hasBindNow = false;

  for (let off = dynOffset; off + 16 <= dynOffset + dynSize; off += 16) {
    const tag = buf.readBigInt64LE(off);
    const val = buf.readBigUInt64LE(off + 8);
    if (tag === ELF_DT_NULL) break;
    if (tag === ELF_DT_NEEDED) neededOffs.push(Number(val));
    else if (tag === ELF_DT_SONAME) sonameOff = Number(val);
    else if (tag === ELF_DT_RUNPATH) runpathOff = Number(val);
    else if (tag === ELF_DT_STRTAB) strtabOff = Number(val);
    else if (tag === ELF_DT_STRSZ) strsz = Number(val);
    else if (tag === ELF_DT_BIND_NOW) hasBindNow = true;
  }

  if (!hasBindNow || strtabOff < 0 || strtabOff + strsz > buf.length) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_HARDENING_MISSING",
      "PT_DYNAMIC missing DT_BIND_NOW or valid DT_STRTAB/DT_STRSZ.",
    );
  }

  const readDynStr = (strOff: number): string => {
    if (strOff < 0 || strOff >= strsz) {
      throw new Lineageos24GapVerifierError("ERR_ELF_BAD_DYNSTR", `String offset ${strOff} out of bounds.`);
    }
    const start = strtabOff + strOff;
    let end = start;
    while (end < strtabOff + strsz && buf[end] !== 0) end++;
    return buf.subarray(start, end).toString("utf8");
  };

  const soname = sonameOff >= 0 ? readDynStr(sonameOff) : "";
  const runpath = runpathOff >= 0 ? readDynStr(runpathOff) : "";
  const needed = neededOffs.map((o) => readDynStr(o));

  if (!soname || needed.length === 0) {
    throw new Lineageos24GapVerifierError(
      "ERR_ELF_DYNAMIC_INCOMPLETE",
      "ET_DYN binary must declare DT_SONAME and at least one DT_NEEDED library.",
    );
  }

  // Validate DT_RUNPATH against relative/world-writable injection
  if (runpath) {
    for (const dir of runpath.split(":")) {
      if (
        !dir.startsWith("/") ||
        dir.includes("..") ||
        dir.startsWith("/tmp") ||
        dir.startsWith("/data/local/tmp")
      ) {
        throw new Lineageos24GapVerifierError(
          "ERR_ELF_INSECURE_RUNPATH",
          `Rejected insecure DT_RUNPATH entry '${dir}'.`,
        );
      }
    }
  }

  return {
    machine: eMachine === ELF_EM_X86_64 ? "x86_64" : "aarch64",
    soname,
    needed,
    runpath,
    hasRelro,
    hasBindNow,
    elfSha256: sha256Hex(buf),
  };
}

export interface UsbInstallGuardInput {
  logicalSectorBytes: number;
  existingInstallMarkerPresent: boolean;
  ownerDestructiveWipeTokenVerified: boolean;
  bootMode: "ram-live" | "recovery" | "normal";
  mountUserdataRw: boolean;
  userdataUnlockVerified: boolean;
}

export function verifyUsbInstallGuardAndRecoveryIsolation(
  input: UsbInstallGuardInput,
): { decision: "admit"; detail: string } {
  if (input.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new Lineageos24GapVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `USB install guard refused logicalSectorBytes=${input.logicalSectorBytes}; only 512e allowed.`,
    );
  }
  if (input.existingInstallMarkerPresent && !input.ownerDestructiveWipeTokenVerified) {
    throw new Lineageos24GapVerifierError(
      "ERR_USB_SECOND_INSTALL_BLOCKED",
      "Refused second USB install onto already-provisioned 512e NVMe without verified owner destructive-wipe token.",
    );
  }
  if (input.bootMode === "recovery" && input.mountUserdataRw && !input.userdataUnlockVerified) {
    throw new Lineageos24GapVerifierError(
      "ERR_RECOVERY_USERDATA_ISOLATION_VIOLATION",
      "Recovery image refused RW mount of encrypted userdata without verified unlock credential.",
    );
  }
  return {
    decision: "admit",
    detail: `mode=${input.bootMode}, 512e=true, installGuard=ok, recoveryIsolation=ok`,
  };
}

function verifySurfaceL04RamLiveInitramfsBoot(): SurfaceGapVerificationResult {
  const validElf = buildElf64DynamicBinary({
    machine: "x86_64",
    soname: "libawai_stage1_linker64.so",
    needed: ["libc.so", "libdl.so", "libm.so"],
    runpath: "/system/lib64:/apex/com.android.runtime/lib64/bionic",
  });
  const validCpio = buildNewcCpioArchive([
    { name: "init", mode: 0o100755, data: validElf },
    { name: "etc/fstab.7735hs", mode: 0o100644, data: Buffer.from("/dev/block/nvme0n1p9 /super ext4 ro,verity\n") },
    { name: "system/bin/linker64", mode: 0o100755, data: validElf },
  ]);

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L0.4-pos-newc-cpio-initramfs", () => {
      const r = verifyNewcCpioInitramfs(validCpio, ["init", "etc/fstab.7735hs", "system/bin/linker64"]);
      return `Verified ${r.entries.length} newc CPIO entries (sha256=${r.archiveSha256.slice(0, 12)})`;
    }),
    runPositiveCheck("L0.4-pos-bionic-elf64-linker64-wx-relro", () => {
      const r = verifyElf64LinkerContract(validElf);
      return `Verified ELF64 ET_DYN ${r.machine} soname=${r.soname} relro=${r.hasRelro} bindNow=${r.hasBindNow}`;
    }),
    runPositiveCheck("L0.4-pos-usb-install-guard-clean-512e", () => {
      const r = verifyUsbInstallGuardAndRecoveryIsolation({
        logicalSectorBytes: 512,
        existingInstallMarkerPresent: false,
        ownerDestructiveWipeTokenVerified: false,
        bootMode: "ram-live",
        mountUserdataRw: false,
        userdataUnlockVerified: false,
      });
      return r.detail;
    }),
    runNegativeCheck("L0.4-neg-cpio-corrupt-magic", "ERR_CPIO_BAD_MAGIC", () => {
      const bad = Buffer.from(validCpio);
      bad.write("070799", 0, "ascii");
      verifyNewcCpioInitramfs(bad, ["init"]);
    }),
    runNegativeCheck("L0.4-neg-cpio-path-traversal", "ERR_CPIO_PATH_TRAVERSAL", () => {
      const bad = buildNewcCpioArchive([
        { name: "../etc/shadow", mode: 0o100600, data: Buffer.from("root:*") },
      ]);
      verifyNewcCpioInitramfs(bad, []);
    }),
    runNegativeCheck("L0.4-neg-elf64-wx-violation", "ERR_ELF_WX_VIOLATION", () => {
      const bad = buildElf64DynamicBinary({
        machine: "x86_64",
        soname: "libbad.so",
        needed: ["libc.so"],
        runpath: "/system/lib64",
        codeFlags: ELF_PF_R | ELF_PF_W | ELF_PF_X,
      });
      verifyElf64LinkerContract(bad);
    }),
    runNegativeCheck("L0.4-neg-elf64-missing-relro", "ERR_ELF_HARDENING_MISSING", () => {
      const bad = buildElf64DynamicBinary({
        machine: "aarch64",
        soname: "libnorelro.so",
        needed: ["libc.so"],
        runpath: "/system/lib64",
        includeRelro: false,
      });
      verifyElf64LinkerContract(bad);
    }),
    runNegativeCheck("L0.4-neg-elf64-insecure-runpath", "ERR_ELF_INSECURE_RUNPATH", () => {
      const bad = buildElf64DynamicBinary({
        machine: "x86_64",
        soname: "libbadrunpath.so",
        needed: ["libc.so"],
        runpath: "/data/local/tmp:../evil",
      });
      verifyElf64LinkerContract(bad);
    }),
    runNegativeCheck("L0.4-neg-usb-second-install-refused", "ERR_USB_SECOND_INSTALL_BLOCKED", () => {
      verifyUsbInstallGuardAndRecoveryIsolation({
        logicalSectorBytes: 512,
        existingInstallMarkerPresent: true,
        ownerDestructiveWipeTokenVerified: false,
        bootMode: "ram-live",
        mountUserdataRw: false,
        userdataUnlockVerified: false,
      });
    }),
    runNegativeCheck("L0.4-neg-recovery-userdata-rw-refused", "ERR_RECOVERY_USERDATA_ISOLATION_VIOLATION", () => {
      verifyUsbInstallGuardAndRecoveryIsolation({
        logicalSectorBytes: 512,
        existingInstallMarkerPresent: false,
        ownerDestructiveWipeTokenVerified: false,
        bootMode: "recovery",
        mountUserdataRw: true,
        userdataUnlockVerified: false,
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L0.4-ram-live-initramfs-boot",
    "L0",
    "newc-cpio-initramfs+bionic-elf64-linker64-wx+usb-recovery-guard",
    checks,
    {
      initramfsCpioSha256: sha256Hex(validCpio),
      linker64ElfSha256: sha256Hex(validElf),
    },
  );
}

// ===========================================================================
// 2. L2.3: Android super LP Metadata + dm-verity v1 Merkle Tree + Treble VINTF
// ===========================================================================

const LP_METADATA_GEOMETRY_MAGIC = 0x414c5030; // "LP0A" little-endian
const LP_PARTITION_ATTR_READONLY = 0x1;

export interface LpPartitionExtentSpec {
  name: string;
  attributes: number;
  startSector: number;
  numSectors: number;
}

export function buildLpMetadataSuperHeader(
  superTotalSectors: number,
  partitions: readonly LpPartitionExtentSpec[],
): Buffer {
  // 128-byte binary header + N * 64-byte partition descriptors
  const tableBuf = Buffer.alloc(partitions.length * 64);
  for (let i = 0; i < partitions.length; i++) {
    const p = partitions[i];
    const base = i * 64;
    Buffer.from(p.name, "ascii").copy(tableBuf, base, 0, Math.min(36, p.name.length));
    tableBuf.writeUInt32LE(p.attributes >>> 0, base + 36);
    tableBuf.writeBigUInt64LE(BigInt(p.startSector), base + 40);
    tableBuf.writeBigUInt64LE(BigInt(p.numSectors), base + 48);
  }
  const tableHash = sha256Bytes(tableBuf);

  const hdr = Buffer.alloc(128);
  hdr.writeUInt32LE(LP_METADATA_GEOMETRY_MAGIC, 0);
  hdr.writeUInt16LE(10, 4); // major_version
  hdr.writeUInt16LE(2, 6); // minor_version
  hdr.writeUInt32LE(128, 8); // header_size
  hdr.writeUInt32LE(partitions.length, 12);
  hdr.writeBigUInt64LE(BigInt(superTotalSectors), 16);
  hdr.writeUInt32LE(512, 24); // logical_sector_bytes (512e)
  tableHash.copy(hdr, 32); // 32..64 table SHA-256
  // Header SHA-256 over bytes 0..96 stored at 96..128
  const hdrHash = sha256Bytes(hdr.subarray(0, 96));
  hdrHash.copy(hdr, 96);

  return Buffer.concat([hdr, tableBuf]);
}

export function verifyLpMetadataSuper(lpBytes: Uint8Array): {
  partitionCount: number;
  superTotalSectors: number;
  partitions: LpPartitionExtentSpec[];
} {
  const buf = Buffer.from(lpBytes);
  if (buf.length < 128) {
    throw new Lineageos24GapVerifierError("ERR_LP_TRUNCATED", "LP metadata shorter than 128 bytes.");
  }
  const magic = buf.readUInt32LE(0);
  if (magic !== LP_METADATA_GEOMETRY_MAGIC) {
    throw new Lineageos24GapVerifierError(
      "ERR_LP_BAD_MAGIC",
      `Expected LP metadata magic 0x414c5030, got 0x${magic.toString(16)}.`,
    );
  }
  const major = buf.readUInt16LE(4);
  if (major !== 10) {
    throw new Lineageos24GapVerifierError("ERR_LP_VERSION_MISMATCH", `Expected LP major=10, got ${major}.`);
  }
  const logicalSector = buf.readUInt32LE(24);
  if (logicalSector !== 512) {
    throw new Lineageos24GapVerifierError("ERR_SECTOR_SIZE_NOT_512E", `LP metadata logical sector=${logicalSector} !== 512.`);
  }
  const expectedHdrHash = buf.subarray(96, 128);
  const actualHdrHash = sha256Bytes(buf.subarray(0, 96));
  if (!expectedHdrHash.equals(actualHdrHash)) {
    throw new Lineageos24GapVerifierError("ERR_LP_HEADER_CHECKSUM", "LP metadata header SHA-256 mismatch.");
  }

  const partCount = buf.readUInt32LE(12);
  const superTotalSectors = Number(buf.readBigUInt64LE(16));
  const tableBuf = buf.subarray(128, 128 + partCount * 64);
  if (tableBuf.length !== partCount * 64) {
    throw new Lineageos24GapVerifierError("ERR_LP_TRUNCATED", "LP partition table truncated.");
  }
  const expectedTableHash = buf.subarray(32, 64);
  if (!expectedTableHash.equals(sha256Bytes(tableBuf))) {
    throw new Lineageos24GapVerifierError("ERR_LP_TABLE_CHECKSUM", "LP partition table SHA-256 mismatch.");
  }

  const partitions: LpPartitionExtentSpec[] = [];
  let cursor = 0;
  for (let i = 0; i < partCount; i++) {
    const base = i * 64;
    const rawName = tableBuf.subarray(base, base + 36);
    const nulIdx = rawName.indexOf(0);
    const name = rawName.subarray(0, nulIdx === -1 ? 36 : nulIdx).toString("ascii");
    const attributes = tableBuf.readUInt32LE(base + 36);
    const startSector = Number(tableBuf.readBigUInt64LE(base + 40));
    const numSectors = Number(tableBuf.readBigUInt64LE(base + 48));

    if ((attributes & LP_PARTITION_ATTR_READONLY) === 0) {
      throw new Lineageos24GapVerifierError(
        "ERR_LP_PARTITION_NOT_READONLY",
        `super dynamic partition '${name}' missing LP_PARTITION_ATTR_READONLY.`,
      );
    }
    if (startSector < cursor || numSectors === 0 || startSector + numSectors > superTotalSectors) {
      throw new Lineageos24GapVerifierError(
        "ERR_LP_EXTENT_OUT_OF_BOUNDS",
        `super partition '${name}' extent [${startSector}, ${startSector + numSectors}) overlaps or exceeds super (${superTotalSectors}).`,
      );
    }
    cursor = startSector + numSectors;
    partitions.push({ name, attributes, startSector, numSectors });
  }
  return { partitionCount: partCount, superTotalSectors, partitions };
}

export interface DmVerityImageBundle {
  superblock: Buffer;
  dataBlocks: Buffer;
  salt: Buffer;
  rootDigestHex: string;
}

export function buildDmVerityImageAndMerkleTree(blockCount: number, saltHex: string): DmVerityImageBundle {
  const blockSize = 4096;
  const salt = Buffer.from(saltHex, "hex");
  const dataBlocks = Buffer.alloc(blockCount * blockSize);
  for (let i = 0; i < blockCount; i++) {
    const pattern = sha256Bytes(Buffer.from(`aiueos-super-block-${i}`, "utf8"));
    for (let off = 0; off < blockSize; off += 32) {
      pattern.copy(dataBlocks, i * blockSize + off);
    }
  }
  const rootDigest = computeDmVerityMerkleRoot(dataBlocks, blockSize, salt);

  // Linux dm-verity v1 superblock (512 bytes)
  const sb = Buffer.alloc(512);
  Buffer.from("verity\0\0", "ascii").copy(sb, 0);
  sb.writeUInt32LE(1, 8); // version = 1
  sb.writeUInt32LE(1, 12); // hash_type = 1 (normal)
  Buffer.from("a10e050077354500a10e050077354501", "hex").copy(sb, 16); // UUID 16B
  Buffer.from("sha256", "ascii").copy(sb, 32); // algorithm 32B
  sb.writeUInt32LE(blockSize, 64); // data_block_size
  sb.writeUInt32LE(blockSize, 68); // hash_block_size
  sb.writeBigUInt64LE(BigInt(blockCount), 72); // data_blocks
  sb.writeUInt16LE(salt.length, 80); // salt_size
  salt.copy(sb, 88); // salt (max 256B)

  return { superblock: sb, dataBlocks, salt, rootDigestHex: rootDigest.toString("hex") };
}

export function computeDmVerityMerkleRoot(
  dataBlocks: Uint8Array,
  blockSize: number,
  salt: Uint8Array,
): Buffer {
  const dataBuf = Buffer.from(dataBlocks);
  const blockCount = dataBuf.length / blockSize;
  if (!Number.isInteger(blockCount) || blockCount <= 0) {
    throw new Lineageos24GapVerifierError("ERR_VERITY_BLOCK_ALIGNMENT", "Data length not aligned to blockSize.");
  }

  // Leaf level: hash each 4096B block as SHA-256(salt || block)
  let levelHashes: Buffer[] = [];
  for (let i = 0; i < blockCount; i++) {
    const blk = dataBuf.subarray(i * blockSize, (i + 1) * blockSize);
    levelHashes.push(createHash("sha256").update(salt).update(blk).digest());
  }

  // Fold levels up to single root digest (hashesPerBlock = blockSize / 32 = 128)
  const hashesPerBlock = Math.floor(blockSize / 32);
  while (levelHashes.length > 1) {
    const nextLevel: Buffer[] = [];
    for (let i = 0; i < levelHashes.length; i += hashesPerBlock) {
      const hashBlock = Buffer.alloc(blockSize);
      for (let j = 0; j < hashesPerBlock && i + j < levelHashes.length; j++) {
        levelHashes[i + j].copy(hashBlock, j * 32);
      }
      nextLevel.push(createHash("sha256").update(salt).update(hashBlock).digest());
    }
    levelHashes = nextLevel;
  }
  return levelHashes[0];
}

export function verifyDmVerityMerkleTree(
  superblock: Uint8Array,
  dataBlocks: Uint8Array,
  expectedRootDigestHex: string,
): { rootDigestHex: string; dataBlocks: number; blockSize: number } {
  const sb = Buffer.from(superblock);
  if (sb.length !== 512) {
    throw new Lineageos24GapVerifierError("ERR_VERITY_BAD_SUPERBLOCK", "dm-verity superblock must be 512 bytes.");
  }
  const magic = sb.subarray(0, 8).toString("ascii");
  if (magic !== "verity\0\0") {
    throw new Lineageos24GapVerifierError(
      "ERR_VERITY_BAD_MAGIC",
      `Expected dm-verity magic 'verity\\0\\0', got '${magic}'.`,
    );
  }
  const version = sb.readUInt32LE(8);
  const hashType = sb.readUInt32LE(12);
  const rawAlgo = sb.subarray(32, 64);
  const algo = rawAlgo.subarray(0, rawAlgo.indexOf(0)).toString("ascii");
  const dataBlockSize = sb.readUInt32LE(64);
  const hashBlockSize = sb.readUInt32LE(68);
  const declaredBlocks = Number(sb.readBigUInt64LE(72));
  const saltSize = sb.readUInt16LE(80);

  if (version !== 1 || hashType !== 1 || algo !== "sha256" || dataBlockSize !== 4096 || hashBlockSize !== 4096) {
    throw new Lineageos24GapVerifierError(
      "ERR_VERITY_UNSUPPORTED_PARAMS",
      `Unsupported dm-verity params (v=${version}, hashType=${hashType}, algo=${algo}, bs=${dataBlockSize}).`,
    );
  }
  if (dataBlocks.length !== declaredBlocks * dataBlockSize) {
    throw new Lineageos24GapVerifierError(
      "ERR_VERITY_SIZE_MISMATCH",
      `dm-verity data size ${dataBlocks.length} !== declared ${declaredBlocks * dataBlockSize}.`,
    );
  }
  const salt = sb.subarray(88, 88 + saltSize);
  const actualRootHex = computeDmVerityMerkleRoot(dataBlocks, dataBlockSize, salt).toString("hex");
  if (actualRootHex !== expectedRootDigestHex) {
    throw new Lineageos24GapVerifierError(
      "ERR_VERITY_MERKLE_MISMATCH",
      `dm-verity Merkle root mismatch: expected=${expectedRootDigestHex}, actual=${actualRootHex}.`,
    );
  }
  return { rootDigestHex: actualRootHex, dataBlocks: declaredBlocks, blockSize: dataBlockSize };
}

export interface VintfHalDeclaration {
  name: string;
  format: "aidl" | "hidl";
  transport: "binder" | "hwbinder" | "passthrough";
  version: number;
  instance: string;
}

export interface VintfMatrixRequirement {
  name: string;
  format: "aidl" | "hidl";
  minVersion: number;
  maxVersion: number;
  requiredTransport: "binder" | "hwbinder";
  instance: string;
}

export function verifyTrebleVintfCompatibilityMatrix(input: {
  deviceFcmTargetLevel: number;
  frameworkMinFcmLevel: number;
  deviceHals: readonly VintfHalDeclaration[];
  matrixRequirements: readonly VintfMatrixRequirement[];
}): { matchedHalCount: number; fcmLevel: number } {
  if (input.deviceFcmTargetLevel < input.frameworkMinFcmLevel) {
    throw new Lineageos24GapVerifierError(
      "ERR_VINTF_FCM_LEVEL_MISMATCH",
      `Device VINTF target-level ${input.deviceFcmTargetLevel} < required Android 17 FCM ${input.frameworkMinFcmLevel}.`,
    );
  }
  for (const hal of input.deviceHals) {
    if (hal.format === "aidl" && hal.transport !== "binder") {
      throw new Lineageos24GapVerifierError(
        "ERR_VINTF_DISALLOWED_TRANSPORT",
        `AIDL HAL '${hal.name}' must use binder transport; got '${hal.transport}'.`,
      );
    }
    if (hal.transport === "passthrough") {
      throw new Lineageos24GapVerifierError(
        "ERR_VINTF_DISALLOWED_TRANSPORT",
        `Passthrough HAL transport forbidden for Treble-isolated HAL '${hal.name}'.`,
      );
    }
  }
  for (const req of input.matrixRequirements) {
    const match = input.deviceHals.find(
      (h) => h.name === req.name && h.format === req.format && h.instance === req.instance,
    );
    if (!match) {
      throw new Lineageos24GapVerifierError(
        "ERR_VINTF_HAL_MISSING",
        `Compatibility matrix required HAL '${req.name}/${req.instance}' missing from device manifest.`,
      );
    }
    if (match.transport !== req.requiredTransport) {
      throw new Lineageos24GapVerifierError(
        "ERR_VINTF_DISALLOWED_TRANSPORT",
        `HAL '${req.name}' transport '${match.transport}' !== required '${req.requiredTransport}'.`,
      );
    }
    if (match.version < req.minVersion || match.version > req.maxVersion) {
      throw new Lineageos24GapVerifierError(
        "ERR_VINTF_VERSION_MISMATCH",
        `HAL '${req.name}' version ${match.version} outside matrix range [${req.minVersion}, ${req.maxVersion}].`,
      );
    }
  }
  return { matchedHalCount: input.matrixRequirements.length, fcmLevel: input.deviceFcmTargetLevel };
}

function verifySurfaceL23DmVeritySuperAndVintf(): SurfaceGapVerificationResult {
  const lpBytes = buildLpMetadataSuperHeader(16_777_216, [
    { name: "system_a", attributes: LP_PARTITION_ATTR_READONLY, startSector: 2048, numSectors: 4_194_304 },
    { name: "vendor_a", attributes: LP_PARTITION_ATTR_READONLY, startSector: 4_196_352, numSectors: 2_097_152 },
    { name: "product_a", attributes: LP_PARTITION_ATTR_READONLY, startSector: 6_293_504, numSectors: 2_097_152 },
  ]);
  const verity = buildDmVerityImageAndMerkleTree(16, "0123456789abcdef0123456789abcdef");

  const validVintf = {
    deviceFcmTargetLevel: 202604,
    frameworkMinFcmLevel: 202604,
    deviceHals: [
      { name: "android.hardware.boot", format: "aidl" as const, transport: "binder" as const, version: 1, instance: "default" },
      { name: "android.hardware.security.keymint", format: "aidl" as const, transport: "binder" as const, version: 3, instance: "default" },
      { name: "android.hardware.graphics.composer3", format: "aidl" as const, transport: "binder" as const, version: 3, instance: "default" },
    ],
    matrixRequirements: [
      { name: "android.hardware.boot", format: "aidl" as const, minVersion: 1, maxVersion: 2, requiredTransport: "binder" as const, instance: "default" },
      { name: "android.hardware.security.keymint", format: "aidl" as const, minVersion: 3, maxVersion: 4, requiredTransport: "binder" as const, instance: "default" },
      { name: "android.hardware.graphics.composer3", format: "aidl" as const, minVersion: 3, maxVersion: 3, requiredTransport: "binder" as const, instance: "default" },
    ],
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L2.3-pos-lp-metadata-super-ro", () => {
      const r = verifyLpMetadataSuper(lpBytes);
      return `Verified ${r.partitionCount} RO super partitions within ${r.superTotalSectors} 512e sectors`;
    }),
    runPositiveCheck("L2.3-pos-dm-verity-merkle-root", () => {
      const r = verifyDmVerityMerkleTree(verity.superblock, verity.dataBlocks, verity.rootDigestHex);
      return `Verified dm-verity v1 Merkle root ${r.rootDigestHex.slice(0, 16)} over ${r.dataBlocks}x${r.blockSize}B blocks`;
    }),
    runPositiveCheck("L2.3-pos-treble-vintf-matrix", () => {
      const r = verifyTrebleVintfCompatibilityMatrix(validVintf);
      return `Verified ${r.matchedHalCount} AIDL binder HALs at FCM target-level ${r.fcmLevel}`;
    }),
    runNegativeCheck("L2.3-neg-lp-writable-partition", "ERR_LP_PARTITION_NOT_READONLY", () => {
      const bad = buildLpMetadataSuperHeader(16_777_216, [
        { name: "system_a", attributes: 0, startSector: 2048, numSectors: 1024 },
      ]);
      verifyLpMetadataSuper(bad);
    }),
    runNegativeCheck("L2.3-neg-dm-verity-data-bitflip", "ERR_VERITY_MERKLE_MISMATCH", () => {
      const tampered = Buffer.from(verity.dataBlocks);
      tampered[4096 * 7 + 13] ^= 0x01;
      verifyDmVerityMerkleTree(verity.superblock, tampered, verity.rootDigestHex);
    }),
    runNegativeCheck("L2.3-neg-dm-verity-bad-magic", "ERR_VERITY_BAD_MAGIC", () => {
      const badSb = Buffer.from(verity.superblock);
      badSb.write("corrupt!", 0, "ascii");
      verifyDmVerityMerkleTree(badSb, verity.dataBlocks, verity.rootDigestHex);
    }),
    runNegativeCheck("L2.3-neg-vintf-version-mismatch", "ERR_VINTF_VERSION_MISMATCH", () => {
      verifyTrebleVintfCompatibilityMatrix({
        ...validVintf,
        deviceHals: validVintf.deviceHals.map((h) =>
          h.name === "android.hardware.security.keymint" ? { ...h, version: 1 } : h,
        ),
      });
    }),
    runNegativeCheck("L2.3-neg-vintf-passthrough-forbidden", "ERR_VINTF_DISALLOWED_TRANSPORT", () => {
      verifyTrebleVintfCompatibilityMatrix({
        ...validVintf,
        deviceHals: validVintf.deviceHals.map((h) =>
          h.name === "android.hardware.boot" ? { ...h, transport: "passthrough" as const } : h,
        ),
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L2.3-dm-verity-super-ro",
    "L2",
    "lp-metadata-super+dm-verity-v1-merkle+treble-vintf-matrix",
    checks,
    {
      lpMetadataSha256: sha256Hex(lpBytes),
      dmVerityRootDigest: verity.rootDigestHex,
    },
  );
}

// ===========================================================================
// 3. L2.4: fscrypt v2 + KeyMint/Keystore2 Attestation Chain + WNFS CIDv1
// ===========================================================================

export interface FscryptV2Envelope {
  policyVersion: number;
  contentsMode: "AES_256_XTS";
  filenamesMode: "AES_256_CTS";
  masterKeyIdentifierHex: string;
  ivHex: string;
  aad: string;
  ciphertextHex: string;
  authTagHex: string;
}

function deriveFscryptInMemoryKey(masterSecretLabel: string): { key32: Buffer; keyId16Hex: string } {
  const ikm = sha256Bytes(Buffer.from(`aiueos-fscrypt-v2-ikm:${masterSecretLabel}`, "utf8"));
  const keyId = Buffer.from(hkdfSync("sha512", ikm, Buffer.alloc(0), Buffer.from("fscrypt\0", "ascii"), 16));
  const key32 = Buffer.from(hkdfSync("sha512", ikm, keyId, Buffer.from("fscrypt-inode-aes256gcm\0", "ascii"), 32));
  return { key32, keyId16Hex: keyId.toString("hex") };
}

export function encryptFscryptV2Envelope(
  masterSecretLabel: string,
  aad: string,
  plaintext: Uint8Array,
): FscryptV2Envelope {
  const { key32, keyId16Hex } = deriveFscryptInMemoryKey(masterSecretLabel);
  const iv = sha256Bytes(Buffer.from(`iv:${masterSecretLabel}:${aad}`, "utf8")).subarray(0, 12);
  const cipher = createCipheriv("aes-256-gcm", key32, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    policyVersion: 2,
    contentsMode: "AES_256_XTS",
    filenamesMode: "AES_256_CTS",
    masterKeyIdentifierHex: keyId16Hex,
    ivHex: iv.toString("hex"),
    aad,
    ciphertextHex: ct.toString("hex"),
    authTagHex: tag.toString("hex"),
  };
}

export function verifyFscryptV2Envelope(
  masterSecretLabel: string,
  env: FscryptV2Envelope,
  expectedPlaintextSha256: string,
): { masterKeyIdentifierHex: string; decryptedSha256: string } {
  if (env.policyVersion !== 2) {
    throw new Lineageos24GapVerifierError(
      "ERR_FSCRYPT_V1_DOWNGRADE",
      `fscrypt policy version must be 2; refused version=${env.policyVersion}.`,
    );
  }
  const { key32, keyId16Hex } = deriveFscryptInMemoryKey(masterSecretLabel);
  if (env.masterKeyIdentifierHex !== keyId16Hex) {
    throw new Lineageos24GapVerifierError(
      "ERR_FSCRYPT_KEY_ID_MISMATCH",
      `fscrypt v2 master_key_identifier mismatch.`,
    );
  }
  try {
    const decipher = createDecipheriv("aes-256-gcm", key32, Buffer.from(env.ivHex, "hex"));
    decipher.setAAD(Buffer.from(env.aad, "utf8"));
    decipher.setAuthTag(Buffer.from(env.authTagHex, "hex"));
    const pt = Buffer.concat([
      decipher.update(Buffer.from(env.ciphertextHex, "hex")),
      decipher.final(),
    ]);
    const actualSha = sha256Hex(pt);
    if (actualSha !== expectedPlaintextSha256) {
      throw new Lineageos24GapVerifierError("ERR_FSCRYPT_PLAINTEXT_MISMATCH", "Decrypted plaintext digest mismatch.");
    }
    return { masterKeyIdentifierHex: keyId16Hex, decryptedSha256: actualSha };
  } catch (err) {
    if (err instanceof Lineageos24GapVerifierError) throw err;
    throw new Lineageos24GapVerifierError(
      "ERR_FSCRYPT_AUTH_TAG_FAILED",
      "AES-256-GCM authentication tag verification failed on userdata ciphertext.",
    );
  }
}

export interface KeyMintAttestationCert {
  subject: string;
  issuer: string;
  publicKeySpkiBase64: string;
  securityLevel: "STRONGBOX" | "TRUSTED_ENVIRONMENT" | "SOFTWARE";
  verifiedBootState: "VERIFIED" | "SELF_SIGNED" | "UNVERIFIED" | "FAILED";
  deviceLocked: boolean;
  osVersion: number;
  osPatchLevel: number;
  exportablePrivateKey: boolean;
  signatureBase64: string;
}

function canonicalCertBody(cert: Omit<KeyMintAttestationCert, "signatureBase64">): Buffer {
  return Buffer.from(
    JSON.stringify({
      deviceLocked: cert.deviceLocked,
      exportablePrivateKey: cert.exportablePrivateKey,
      issuer: cert.issuer,
      osPatchLevel: cert.osPatchLevel,
      osVersion: cert.osVersion,
      publicKeySpkiBase64: cert.publicKeySpkiBase64,
      securityLevel: cert.securityLevel,
      subject: cert.subject,
      verifiedBootState: cert.verifiedBootState,
    }),
    "utf8",
  );
}

export function buildKeyMintAttestationChain(options: {
  rootSigner: DeterministicEd25519Signer;
  intermediateSigner: DeterministicEd25519Signer;
  leafSigner: DeterministicEd25519Signer;
  securityLevel?: "STRONGBOX" | "TRUSTED_ENVIRONMENT" | "SOFTWARE";
  verifiedBootState?: "VERIFIED" | "SELF_SIGNED" | "UNVERIFIED" | "FAILED";
  deviceLocked?: boolean;
  exportablePrivateKey?: boolean;
}): [KeyMintAttestationCert, KeyMintAttestationCert, KeyMintAttestationCert] {
  const mkCert = (
    subject: string,
    issuer: string,
    subjectSigner: DeterministicEd25519Signer,
    issuerSigner: DeterministicEd25519Signer,
    overrides: Partial<Omit<KeyMintAttestationCert, "signatureBase64">> = {},
  ): KeyMintAttestationCert => {
    const body: Omit<KeyMintAttestationCert, "signatureBase64"> = {
      subject,
      issuer,
      publicKeySpkiBase64: subjectSigner.spkiDer.toString("base64"),
      securityLevel: overrides.securityLevel ?? "TRUSTED_ENVIRONMENT",
      verifiedBootState: overrides.verifiedBootState ?? "VERIFIED",
      deviceLocked: overrides.deviceLocked ?? true,
      osVersion: 170000,
      osPatchLevel: 202612,
      exportablePrivateKey: overrides.exportablePrivateKey ?? false,
    };
    const sig = ed25519Sign(canonicalCertBody(body), issuerSigner);
    return { ...body, signatureBase64: sig.toString("base64") };
  };

  const root = mkCert("awai-keymint-root-v1", "awai-keymint-root-v1", options.rootSigner, options.rootSigner);
  const inter = mkCert(
    "awai-keymint-intermediate-v1",
    "awai-keymint-root-v1",
    options.intermediateSigner,
    options.rootSigner,
  );
  const leaf = mkCert(
    "awai-keymint-leaf-userdata-v1",
    "awai-keymint-intermediate-v1",
    options.leafSigner,
    options.intermediateSigner,
    {
      securityLevel: options.securityLevel ?? "STRONGBOX",
      verifiedBootState: options.verifiedBootState ?? "VERIFIED",
      deviceLocked: options.deviceLocked ?? true,
      exportablePrivateKey: options.exportablePrivateKey ?? false,
    },
  );
  return [leaf, inter, root];
}

export function verifyKeyMintAttestationChain(
  chain: readonly [KeyMintAttestationCert, KeyMintAttestationCert, KeyMintAttestationCert],
  trustedRootSpkiSha256: string,
): { leafFingerprint: string; rootSpkiSha256: string; securityLevel: string } {
  const [leaf, inter, root] = chain;
  const rootSpki = Buffer.from(root.publicKeySpkiBase64, "base64");
  const rootSpkiSha256 = sha256Hex(rootSpki);
  if (rootSpkiSha256 !== trustedRootSpkiSha256) {
    throw new Lineageos24GapVerifierError(
      "ERR_KEYMINT_UNTRUSTED_ROOT",
      `KeyMint root SPKI digest ${rootSpkiSha256} does not match pinned trust root.`,
    );
  }

  // Verify self-signed root -> intermediate -> leaf signatures
  const verifyLink = (cert: KeyMintAttestationCert, issuerCert: KeyMintAttestationCert): void => {
    if (cert.issuer !== issuerCert.subject) {
      throw new Lineageos24GapVerifierError("ERR_KEYMINT_CHAIN_BROKEN", `Issuer mismatch: ${cert.issuer} !== ${issuerCert.subject}.`);
    }
    const { signatureBase64, ...body } = cert;
    const ok = ed25519Verify(
      canonicalCertBody(body),
      Buffer.from(issuerCert.publicKeySpkiBase64, "base64"),
      Buffer.from(signatureBase64, "base64"),
    );
    if (!ok) {
      throw new Lineageos24GapVerifierError(
        "ERR_KEYMINT_BAD_SIGNATURE",
        `Ed25519 signature verification failed for KeyMint cert '${cert.subject}'.`,
      );
    }
  };
  verifyLink(root, root);
  verifyLink(inter, root);
  verifyLink(leaf, inter);

  if (leaf.securityLevel === "SOFTWARE") {
    throw new Lineageos24GapVerifierError(
      "ERR_KEYMINT_SOFTWARE_LEVEL_FORBIDDEN",
      "Hardware-backed KeyMint attestation refuses SOFTWARE-only securityLevel.",
    );
  }
  if (!leaf.deviceLocked || leaf.verifiedBootState !== "VERIFIED") {
    throw new Lineageos24GapVerifierError(
      "ERR_KEYMINT_BOOT_STATE_UNTRUSTED",
      `KeyMint attestation requires deviceLocked=true & VERIFIED boot; got locked=${leaf.deviceLocked} state=${leaf.verifiedBootState}.`,
    );
  }
  if (leaf.exportablePrivateKey) {
    throw new Lineageos24GapVerifierError(
      "ERR_ADR0093_KEY_EXPORT_FORBIDDEN",
      "ADR-0093 strictly forbids exportable hardware-backed KeyMint/Credential-Card private keys.",
    );
  }

  return {
    leafFingerprint: sha256Hex(Buffer.from(leaf.publicKeySpkiBase64, "base64")).slice(0, 16),
    rootSpkiSha256,
    securityLevel: leaf.securityLevel,
  };
}

function verifySurfaceL24UserdataFscryptKeymintWnfs(): SurfaceGapVerificationResult {
  const plaintext = Buffer.from("awai-wnfs-inode:v1:userdata-block-0001", "utf8");
  const plaintextSha = sha256Hex(plaintext);
  const env = encryptFscryptV2Envelope("awai-7735hs-userdata-slot-a", "inode:1045:wnfs-root", plaintext);

  const rootSigner = deriveDeterministicEd25519Signer("keymint-root-v1");
  const interSigner = deriveDeterministicEd25519Signer("keymint-inter-v1");
  const leafSigner = deriveDeterministicEd25519Signer("keymint-leaf-v1");
  const rogueRoot = deriveDeterministicEd25519Signer("keymint-rogue-root");
  const validChain = buildKeyMintAttestationChain({
    rootSigner,
    intermediateSigner: interSigner,
    leafSigner,
  });

  const wnfsBlock = computeDagCborCidV1({
    schema: "awai.wnfs-encrypted-block.v1",
    masterKeyIdentifierHex: env.masterKeyIdentifierHex,
    ivHex: env.ivHex,
    aad: env.aad,
    ciphertextHex: env.ciphertextHex,
    authTagHex: env.authTagHex,
  });

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L2.4-pos-fscrypt-v2-aes256gcm", () => {
      const r = verifyFscryptV2Envelope("awai-7735hs-userdata-slot-a", env, plaintextSha);
      return `Verified fscrypt v2 HKDF keyId=${r.masterKeyIdentifierHex} & AES-256-GCM decrypt`;
    }),
    runPositiveCheck("L2.4-pos-keymint-attestation-chain", () => {
      const r = verifyKeyMintAttestationChain(validChain, rootSigner.spkiSha256);
      return `Verified 3-tier KeyMint Ed25519 chain (level=${r.securityLevel}, leaf=${r.leafFingerprint})`;
    }),
    runPositiveCheck("L2.4-pos-wnfs-dag-cbor-cidv1", () => {
      if (!/^bafyrei[a-z2-7]{52}$/.test(wnfsBlock.cid)) {
        throw new Lineageos24GapVerifierError("ERR_WNFS_BAD_CID", "Invalid WNFS CIDv1.");
      }
      return `Sealed WNFS encrypted block CID=${wnfsBlock.cid}`;
    }),
    runNegativeCheck("L2.4-neg-fscrypt-v1-downgrade", "ERR_FSCRYPT_V1_DOWNGRADE", () => {
      verifyFscryptV2Envelope("awai-7735hs-userdata-slot-a", { ...env, policyVersion: 1 }, plaintextSha);
    }),
    runNegativeCheck("L2.4-neg-fscrypt-ciphertext-tamper", "ERR_FSCRYPT_AUTH_TAG_FAILED", () => {
      const ctBuf = Buffer.from(env.ciphertextHex, "hex");
      ctBuf[0] ^= 0xff;
      verifyFscryptV2Envelope(
        "awai-7735hs-userdata-slot-a",
        { ...env, ciphertextHex: ctBuf.toString("hex") },
        plaintextSha,
      );
    }),
    runNegativeCheck("L2.4-neg-keymint-software-level", "ERR_KEYMINT_SOFTWARE_LEVEL_FORBIDDEN", () => {
      const bad = buildKeyMintAttestationChain({
        rootSigner,
        intermediateSigner: interSigner,
        leafSigner,
        securityLevel: "SOFTWARE",
      });
      verifyKeyMintAttestationChain(bad, rootSigner.spkiSha256);
    }),
    runNegativeCheck("L2.4-neg-keymint-unlocked-bootloader", "ERR_KEYMINT_BOOT_STATE_UNTRUSTED", () => {
      const bad = buildKeyMintAttestationChain({
        rootSigner,
        intermediateSigner: interSigner,
        leafSigner,
        deviceLocked: false,
      });
      verifyKeyMintAttestationChain(bad, rootSigner.spkiSha256);
    }),
    runNegativeCheck("L2.4-neg-keymint-untrusted-root", "ERR_KEYMINT_UNTRUSTED_ROOT", () => {
      const bad = buildKeyMintAttestationChain({
        rootSigner: rogueRoot,
        intermediateSigner: interSigner,
        leafSigner,
      });
      verifyKeyMintAttestationChain(bad, rootSigner.spkiSha256);
    }),
    runNegativeCheck("L2.4-neg-adr0093-exportable-key", "ERR_ADR0093_KEY_EXPORT_FORBIDDEN", () => {
      const bad = buildKeyMintAttestationChain({
        rootSigner,
        intermediateSigner: interSigner,
        leafSigner,
        exportablePrivateKey: true,
      });
      verifyKeyMintAttestationChain(bad, rootSigner.spkiSha256);
    }),
  ];

  return summarizeSurfaceChecks(
    "L2.4-userdata-fscrypt-awai-wnfs",
    "L2",
    "fscrypt-v2-aes256gcm+keymint-attestation-chain+wnfs-cidv1",
    checks,
    {
      wnfsBlockCid: wnfsBlock.cid,
      keymintRootSpkiSha256: rootSigner.spkiSha256,
    },
  );
}

// ===========================================================================
// 4. L6.3: ART OAT/VDEX/DEX Checksum Alignment + Ashmem/memfd/DMA-BUF W^X
//    + Kotoba/Amu Selfhost Isolation Boundary (AWAI-160 / ADR-0026 D18)
// ===========================================================================

export function buildMinimalDex041Bytes(payloadTag: string): Buffer {
  const payload = Buffer.from(`kotoba-dex-oracle:${payloadTag}`, "utf8");
  const totalLen = 112 + payload.length;
  const dex = Buffer.alloc(totalLen);
  Buffer.from("dex\n041\0", "ascii").copy(dex, 0);
  dex.writeUInt32LE(totalLen, 32); // file_size
  dex.writeUInt32LE(112, 36); // header_size
  dex.writeUInt32LE(0x12345678, 40); // endian_tag
  payload.copy(dex, 112);
  const sha1 = createHash("sha1").update(dex.subarray(32)).digest();
  sha1.copy(dex, 12);
  const adler = computeAdler32(dex.subarray(12));
  dex.writeUInt32LE(adler, 8);
  return dex;
}

export function buildArtOatAndVdexBundle(dexBytes: Uint8Array, options: {
  oatVersion?: string;
  isa?: "x86_64" | "arm64";
  wxFlags?: number;
} = {}): { oat: Buffer; vdex: Buffer; dexAdler32: number } {
  const dexBuf = Buffer.from(dexBytes);
  const dexAdler32 = dexBuf.readUInt32LE(8);
  const oatVersion = options.oatVersion ?? "245\0";
  const isaCode = (options.isa ?? "x86_64") === "x86_64" ? 5 : 2; // ART InstructionSet::kX86_64=5, kArm64=2
  const kvStore = Buffer.from("compiler-filter\0speed-profile\0kotoba-isolation\0enforced\0", "ascii");
  const oat = Buffer.alloc(64 + kvStore.length);
  Buffer.from("oat\n", "ascii").copy(oat, 0);
  Buffer.from(oatVersion, "ascii").copy(oat, 4, 0, 4);
  // 8..12 adler32_checksum filled below
  oat.writeUInt32LE(isaCode, 12);
  oat.writeUInt32LE(1, 16); // dex_file_count
  oat.writeUInt32LE(dexAdler32, 20); // embedded dex checksum binding
  oat.writeUInt32LE(options.wxFlags ?? (ELF_PF_R | ELF_PF_X), 24);
  oat.writeUInt32LE(kvStore.length, 28);
  kvStore.copy(oat, 64);
  const oatAdler = computeAdler32(oat.subarray(12));
  oat.writeUInt32LE(oatAdler, 8);

  // VDEX binary header: magic "vdex", verifier_deps_version "027\0", dex_section_version "002\0"
  const vdex = Buffer.alloc(32);
  Buffer.from("vdex", "ascii").copy(vdex, 0);
  Buffer.from("027\0", "ascii").copy(vdex, 4);
  Buffer.from("002\0", "ascii").copy(vdex, 8);
  vdex.writeUInt32LE(2, 12); // number_of_sections
  vdex.writeUInt32LE(1, 16); // dex_checksum_count
  vdex.writeUInt32LE(dexAdler32, 20); // dex_checksum[0]
  return { oat, vdex, dexAdler32 };
}

export function verifyArtOatVdexDexAlignment(
  oatBytes: Uint8Array,
  vdexBytes: Uint8Array,
  dexBytes: Uint8Array,
): { oatVersion: string; dexAdler32Hex: string } {
  const oat = Buffer.from(oatBytes);
  const vdex = Buffer.from(vdexBytes);
  const dex = Buffer.from(dexBytes);

  if (dex.length < 112 || dex.subarray(0, 4).toString("ascii") !== "dex\n") {
    throw new Lineageos24GapVerifierError("ERR_DEX_BAD_MAGIC", "Invalid DEX magic.");
  }
  const dexStoredAdler = dex.readUInt32LE(8);
  const dexComputedAdler = computeAdler32(dex.subarray(12));
  if (dexStoredAdler !== dexComputedAdler) {
    throw new Lineageos24GapVerifierError("ERR_DEX_CHECKSUM_MISMATCH", "DEX Adler-32 checksum mismatch.");
  }

  if (oat.length < 64 || oat.subarray(0, 4).toString("ascii") !== "oat\n") {
    throw new Lineageos24GapVerifierError("ERR_OAT_BAD_MAGIC", "Invalid ART OAT magic (expected 'oat\\n').");
  }
  const oatVersion = oat.subarray(4, 8).toString("ascii");
  if (oatVersion !== "245\0" && oatVersion !== "248\0") {
    throw new Lineageos24GapVerifierError(
      "ERR_OAT_VERSION_MISMATCH",
      `Unsupported OAT version '${oatVersion}'; Android 17 LineageOS 24 requires 245/248.`,
    );
  }
  const oatStoredAdler = oat.readUInt32LE(8);
  const oatComputedAdler = computeAdler32(oat.subarray(12));
  if (oatStoredAdler !== oatComputedAdler) {
    throw new Lineageos24GapVerifierError("ERR_OAT_CHECKSUM_MISMATCH", "ART OAT Adler-32 checksum mismatch.");
  }
  const oatWxFlags = oat.readUInt32LE(24);
  if ((oatWxFlags & ELF_PF_W) !== 0 && (oatWxFlags & ELF_PF_X) !== 0) {
    throw new Lineageos24GapVerifierError("ERR_OAT_WX_VIOLATION", "OAT executable section violates W^X.");
  }

  if (vdex.length < 24 || vdex.subarray(0, 4).toString("ascii") !== "vdex") {
    throw new Lineageos24GapVerifierError("ERR_VDEX_BAD_MAGIC", "Invalid VDEX magic.");
  }
  const vdexDepsVer = vdex.subarray(4, 8).toString("ascii");
  if (vdexDepsVer !== "027\0") {
    throw new Lineageos24GapVerifierError("ERR_VDEX_VERSION_MISMATCH", `Unsupported VDEX version '${vdexDepsVer}'.`);
  }

  const oatDexChecksum = oat.readUInt32LE(20);
  const vdexDexChecksum = vdex.readUInt32LE(20);
  if (oatDexChecksum !== dexComputedAdler || vdexDexChecksum !== dexComputedAdler) {
    throw new Lineageos24GapVerifierError(
      "ERR_OAT_VDEX_DEX_CHECKSUM_DRIFT",
      `OAT/VDEX/DEX checksum drift: oat=0x${oatDexChecksum.toString(16)} vdex=0x${vdexDexChecksum.toString(16)} dex=0x${dexComputedAdler.toString(16)}.`,
    );
  }

  return { oatVersion: oatVersion.replace("\0", ""), dexAdler32Hex: dexComputedAdler.toString(16).padStart(8, "0") };
}

const F_SEAL_SEAL = 0x0001;
const F_SEAL_SHRINK = 0x0002;
const F_SEAL_GROW = 0x0004;
const F_SEAL_WRITE = 0x0008;
const REQUIRED_MEMFD_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

export function verifyMemfdDmabufWxTransfer(region: {
  kind: "ashmem" | "memfd" | "dmabuf";
  sizeBytes: number;
  pageAligned: boolean;
  sealsMask: number;
  protRead: boolean;
  protWrite: boolean;
  protExec: boolean;
}): { kind: string; sealsHex: string } {
  if (region.sizeBytes <= 0 || region.sizeBytes % 4096 !== 0 || !region.pageAligned) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEMFD_MISALIGNED",
      `Shared memory region (${region.kind}) must be positive 4096-byte page aligned.`,
    );
  }
  if (region.protWrite && region.protExec) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEMFD_WX_VIOLATION",
      `Shared memory transfer (${region.kind}) violates strict W^X (PROT_WRITE|PROT_EXEC).`,
    );
  }
  if ((region.sealsMask & REQUIRED_MEMFD_SEALS) !== REQUIRED_MEMFD_SEALS) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEMFD_UNSEALED_REGION",
      `Shared memory transfer (${region.kind}) missing mandatory seals 0x0F; got 0x${region.sealsMask.toString(16)}.`,
    );
  }
  return { kind: region.kind, sealsHex: `0x${region.sealsMask.toString(16)}` };
}

export function verifyKotobaSelfhostIsolationBoundary(boundary: {
  runtimeEngine: string;
  otehonRuntimeFallback: boolean;
  artFallbackAllowed: boolean;
  crossSandboxCapabilityGranted: boolean;
}): { runtimeEngine: string } {
  if (boundary.runtimeEngine !== "kotoba-amu-selfhost") {
    throw new Lineageos24GapVerifierError(
      "ERR_AWAI160_NON_SELFHOST_RUNTIME",
      `AWAI-160 requires kotoba-amu-selfhost runtime; refused '${boundary.runtimeEngine}'.`,
    );
  }
  if (boundary.otehonRuntimeFallback || boundary.artFallbackAllowed) {
    throw new Lineageos24GapVerifierError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "ADR-0026 D18 forbids Otehon/ART runtime fallback in AIUEOS execution routes.",
    );
  }
  if (boundary.crossSandboxCapabilityGranted) {
    throw new Lineageos24GapVerifierError(
      "ERR_SANDBOX_CAPABILITY_ESCALATION",
      "Cross-sandbox capability escalation forbidden across Kotoba/Amu isolation realm.",
    );
  }
  return { runtimeEngine: boundary.runtimeEngine };
}

function verifySurfaceL63ArtKotobaIsolation(): SurfaceGapVerificationResult {
  const dex = buildMinimalDex041Bytes("L6.3-kotoba-isolation");
  const { oat, vdex } = buildArtOatAndVdexBundle(dex);

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L6.3-pos-art-oat-vdex-dex-alignment", () => {
      const r = verifyArtOatVdexDexAlignment(oat, vdex, dex);
      return `Verified OAT v${r.oatVersion} + VDEX 027 + DEX 041 Adler-32=0x${r.dexAdler32Hex}`;
    }),
    runPositiveCheck("L6.3-pos-memfd-dmabuf-sealed-wx", () => {
      const r = verifyMemfdDmabufWxTransfer({
        kind: "memfd",
        sizeBytes: 65536,
        pageAligned: true,
        sealsMask: REQUIRED_MEMFD_SEALS,
        protRead: true,
        protWrite: false,
        protExec: true,
      });
      return `Verified sealed W^X ${r.kind} transfer (seals=${r.sealsHex})`;
    }),
    runPositiveCheck("L6.3-pos-kotoba-selfhost-boundary", () => {
      const r = verifyKotobaSelfhostIsolationBoundary({
        runtimeEngine: "kotoba-amu-selfhost",
        otehonRuntimeFallback: false,
        artFallbackAllowed: false,
        crossSandboxCapabilityGranted: false,
      });
      return `Verified AWAI-160 isolation boundary (${r.runtimeEngine})`;
    }),
    runNegativeCheck("L6.3-neg-oat-bad-magic", "ERR_OAT_BAD_MAGIC", () => {
      const badOat = Buffer.from(oat);
      badOat.write("bad!", 0, "ascii");
      verifyArtOatVdexDexAlignment(badOat, vdex, dex);
    }),
    runNegativeCheck("L6.3-neg-vdex-dex-checksum-drift", "ERR_OAT_VDEX_DEX_CHECKSUM_DRIFT", () => {
      const badVdex = Buffer.from(vdex);
      badVdex.writeUInt32LE(0xdeadbeef, 20);
      verifyArtOatVdexDexAlignment(oat, badVdex, dex);
    }),
    runNegativeCheck("L6.3-neg-memfd-wx-violation", "ERR_MEMFD_WX_VIOLATION", () => {
      verifyMemfdDmabufWxTransfer({
        kind: "dmabuf",
        sizeBytes: 4096,
        pageAligned: true,
        sealsMask: REQUIRED_MEMFD_SEALS,
        protRead: true,
        protWrite: true,
        protExec: true,
      });
    }),
    runNegativeCheck("L6.3-neg-memfd-unsealed", "ERR_MEMFD_UNSEALED_REGION", () => {
      verifyMemfdDmabufWxTransfer({
        kind: "ashmem",
        sizeBytes: 4096,
        pageAligned: true,
        sealsMask: F_SEAL_SHRINK,
        protRead: true,
        protWrite: false,
        protExec: true,
      });
    }),
    runNegativeCheck("L6.3-neg-otehon-fallback", "ERR_OTEHON_RUNTIME_FALLBACK", () => {
      verifyKotobaSelfhostIsolationBoundary({
        runtimeEngine: "kotoba-amu-selfhost",
        otehonRuntimeFallback: true,
        artFallbackAllowed: false,
        crossSandboxCapabilityGranted: false,
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L6.3-art-kotoba-isolation-boundary",
    "L6",
    "art-oat-vdex-dex-checksum+memfd-dmabuf-wx+awai160-selfhost-isolation",
    checks,
    {
      oatSha256: sha256Hex(oat),
      vdexSha256: sha256Hex(vdex),
      dexSha256: sha256Hex(dex),
    },
  );
}

// ===========================================================================
// 5. L7.1: SurfaceFlinger / HWComposer BufferQueue, Damage-Rect & Wayland Commit
// ===========================================================================

export type BufferQueueSlotState = "FREE" | "DEQUEUED" | "QUEUED" | "ACQUIRED";

export interface HwcDisplayFrameInput {
  displayWidth: number;
  displayHeight: number;
  slotTransitions: Array<[BufferQueueSlotState, BufferQueueSlotState]>;
  buffer: {
    width: number;
    height: number;
    bytesPerPixel: number;
    strideBytes: number;
    dmabufSealsMask: number;
    executableFlag: boolean;
  };
  layers: Array<{
    layerId: string;
    ownerUid: number;
    callingUid: number;
    zOrder: number;
    displayFrame: { left: number; top: number; right: number; bottom: number };
    damageRects: Array<{ left: number; top: number; right: number; bottom: number }>;
  }>;
  waylandCommitSerials: number[];
}

const LEGAL_BQ_TRANSITIONS = new Set<string>([
  "FREE->DEQUEUED",
  "DEQUEUED->QUEUED",
  "DEQUEUED->FREE",
  "QUEUED->ACQUIRED",
  "ACQUIRED->FREE",
]);

export function verifySurfaceFlingerBufferQueueAndHwc(
  input: HwcDisplayFrameInput,
): { verifiedLayers: number; bufferBytes: number } {
  for (const [from, to] of input.slotTransitions) {
    if (!LEGAL_BQ_TRANSITIONS.has(`${from}->${to}`)) {
      throw new Lineageos24GapVerifierError(
        "ERR_SF_ILLEGAL_BQ_TRANSITION",
        `Illegal BufferQueue slot transition ${from}->${to}.`,
      );
    }
  }

  const b = input.buffer;
  if (b.executableFlag) {
    throw new Lineageos24GapVerifierError(
      "ERR_SF_BUFFER_WX_VIOLATION",
      "GraphicBuffer/DMA-BUF framebuffer must never carry executable flag (W^X).",
    );
  }
  if ((b.dmabufSealsMask & REQUIRED_MEMFD_SEALS) !== REQUIRED_MEMFD_SEALS) {
    throw new Lineageos24GapVerifierError(
      "ERR_SF_DMABUF_UNSEALED",
      `GraphicBuffer DMA-BUF seals 0x${b.dmabufSealsMask.toString(16)} missing required 0x0F.`,
    );
  }
  const minStride = b.width * b.bytesPerPixel;
  if (b.width <= 0 || b.height <= 0 || b.strideBytes < minStride || b.strideBytes % 64 !== 0) {
    throw new Lineageos24GapVerifierError(
      "ERR_SF_BUFFER_STRIDE_INVALID",
      `Invalid GraphicBuffer stride=${b.strideBytes} (min=${minStride}, must be 64-byte aligned).`,
    );
  }
  const bufferBytes = b.strideBytes * b.height;
  if (!Number.isSafeInteger(bufferBytes) || bufferBytes > 256 * 1024 * 1024) {
    throw new Lineageos24GapVerifierError(
      "ERR_SF_BUFFER_SIZE_OVERFLOW",
      `GraphicBuffer allocation ${bufferBytes} exceeds 256 MiB sandbox ceiling.`,
    );
  }

  let prevZ = -Infinity;
  for (const layer of input.layers) {
    if (layer.callingUid !== layer.ownerUid) {
      throw new Lineageos24GapVerifierError(
        "ERR_SF_CROSS_UID_HIJACK",
        `Layer '${layer.layerId}' ownerUid=${layer.ownerUid} !== callingUid=${layer.callingUid}.`,
      );
    }
    if (layer.zOrder <= prevZ) {
      throw new Lineageos24GapVerifierError(
        "ERR_HWC_ZORDER_NON_MONOTONIC",
        `HWC layer '${layer.layerId}' Z-order ${layer.zOrder} not strictly monotonic.`,
      );
    }
    prevZ = layer.zOrder;

    const validateRect = (
      rect: { left: number; top: number; right: number; bottom: number },
      maxW: number,
      maxH: number,
      label: string,
    ): void => {
      if (
        rect.left < 0 ||
        rect.top < 0 ||
        rect.left >= rect.right ||
        rect.top >= rect.bottom ||
        rect.right > maxW ||
        rect.bottom > maxH
      ) {
        throw new Lineageos24GapVerifierError(
          "ERR_HWC_DAMAGE_RECT_OUT_OF_BOUNDS",
          `${label} [${rect.left},${rect.top},${rect.right},${rect.bottom}] outside [0..${maxW}, 0..${maxH}].`,
        );
      }
    };

    validateRect(layer.displayFrame, input.displayWidth, input.displayHeight, `${layer.layerId}.displayFrame`);
    for (const d of layer.damageRects) {
      validateRect(d, input.displayWidth, input.displayHeight, `${layer.layerId}.damageRect`);
    }
  }

  for (let i = 1; i < input.waylandCommitSerials.length; i++) {
    if (input.waylandCommitSerials[i] <= input.waylandCommitSerials[i - 1]) {
      throw new Lineageos24GapVerifierError(
        "ERR_WAYLAND_SERIAL_ROLLBACK",
        "Wayland wl_surface commit serial must increase monotonically.",
      );
    }
  }

  return { verifiedLayers: input.layers.length, bufferBytes };
}

function verifySurfaceL71SurfaceFlingerHwc(): SurfaceGapVerificationResult {
  const validFrame: HwcDisplayFrameInput = {
    displayWidth: 1920,
    displayHeight: 1080,
    slotTransitions: [
      ["FREE", "DEQUEUED"],
      ["DEQUEUED", "QUEUED"],
      ["QUEUED", "ACQUIRED"],
      ["ACQUIRED", "FREE"],
    ],
    buffer: {
      width: 1920,
      height: 1080,
      bytesPerPixel: 4,
      strideBytes: 7680,
      dmabufSealsMask: REQUIRED_MEMFD_SEALS,
      executableFlag: false,
    },
    layers: [
      {
        layerId: "meiji-wallpaper",
        ownerUid: 1000,
        callingUid: 1000,
        zOrder: 10,
        displayFrame: { left: 0, top: 0, right: 1920, bottom: 1080 },
        damageRects: [{ left: 0, top: 0, right: 1920, bottom: 1080 }],
      },
      {
        layerId: "manimani-workspace",
        ownerUid: 10120,
        callingUid: 10120,
        zOrder: 20,
        displayFrame: { left: 80, top: 60, right: 1680, bottom: 980 },
        damageRects: [{ left: 100, top: 80, right: 900, bottom: 600 }],
      },
    ],
    waylandCommitSerials: [101, 102, 103],
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L7.1-pos-sf-bq-hwc-wayland-frame", () => {
      const r = verifySurfaceFlingerBufferQueueAndHwc(validFrame);
      return `Verified ${r.verifiedLayers} HWC layers & ${r.bufferBytes}B sealed DMA-BUF BufferQueue frame`;
    }),
    runNegativeCheck("L7.1-neg-illegal-bq-transition", "ERR_SF_ILLEGAL_BQ_TRANSITION", () => {
      verifySurfaceFlingerBufferQueueAndHwc({
        ...validFrame,
        slotTransitions: [["FREE", "ACQUIRED"]],
      });
    }),
    runNegativeCheck("L7.1-neg-framebuffer-wx-violation", "ERR_SF_BUFFER_WX_VIOLATION", () => {
      verifySurfaceFlingerBufferQueueAndHwc({
        ...validFrame,
        buffer: { ...validFrame.buffer, executableFlag: true },
      });
    }),
    runNegativeCheck("L7.1-neg-damage-rect-out-of-bounds", "ERR_HWC_DAMAGE_RECT_OUT_OF_BOUNDS", () => {
      verifySurfaceFlingerBufferQueueAndHwc({
        ...validFrame,
        layers: [
          {
            ...validFrame.layers[0],
            damageRects: [{ left: 0, top: 0, right: 2048, bottom: 1080 }],
          },
        ],
      });
    }),
    runNegativeCheck("L7.1-neg-cross-uid-surface-hijack", "ERR_SF_CROSS_UID_HIJACK", () => {
      verifySurfaceFlingerBufferQueueAndHwc({
        ...validFrame,
        layers: [{ ...validFrame.layers[1], callingUid: 10999 }],
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L7.1-surfaceflinger-wayland-hwc",
    "L7",
    "surfaceflinger-bufferqueue+hwc-damage-rect+wayland-commit-wx",
    checks,
    {
      frameSpecSha256: sha256Hex(JSON.stringify(validFrame)),
    },
  );
}

// ===========================================================================
// 6. L7.3: Permissioned Clipboard / DnD / WCAG 2.1 A11y + AudioFlinger /
//    TinyALSA / MediaCodec Bounded Buffer & Zero-C Sandbox
// ===========================================================================

function srgbChannelLuminance(c8: number): number {
  const s = c8 / 255;
  return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

export function computeWcagContrastRatio(
  fg: [number, number, number],
  bg: [number, number, number],
): number {
  const lum = (rgb: [number, number, number]): number =>
    0.2126 * srgbChannelLuminance(rgb[0]) +
    0.7152 * srgbChannelLuminance(rgb[1]) +
    0.0722 * srgbChannelLuminance(rgb[2]);
  const l1 = lum(fg);
  const l2 = lum(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

export interface ClipboardA11yInput {
  callerFocused: boolean;
  hasClipboardGrant: boolean;
  mimeType: string;
  payloadBytes: number;
  dndGrantedUris: string[];
  dndRequestedUri: string;
  highContrastMode: boolean;
  fgRgb: [number, number, number];
  bgRgb: [number, number, number];
  scaleFactor: number;
  a11yNodes: Array<{ id: string; parentId: string | null; focusable: boolean; contentDescription: string }>;
}

const FORBIDDEN_CLIPBOARD_MIMES = new Set([
  "application/x-awai-credential",
  "application/x-pem-file",
  "application/x-private-key",
]);

export function verifyClipboardDndAndA11yContract(
  input: ClipboardA11yInput,
): { contrastRatio: number; focusableNodeCount: number } {
  if (!input.callerFocused || !input.hasClipboardGrant) {
    throw new Lineageos24GapVerifierError(
      "ERR_CLIPBOARD_PERMISSION_DENIED",
      `Clipboard access denied (focused=${input.callerFocused}, grant=${input.hasClipboardGrant}).`,
    );
  }
  if (FORBIDDEN_CLIPBOARD_MIMES.has(input.mimeType)) {
    throw new Lineageos24GapVerifierError(
      "ERR_CLIPBOARD_SENSITIVE_MIME_BLOCKED",
      `ADR-0093 blocked sensitive MIME '${input.mimeType}' on clipboard.`,
    );
  }
  if (input.payloadBytes <= 0 || input.payloadBytes > 4 * 1024 * 1024) {
    throw new Lineageos24GapVerifierError("ERR_CLIPBOARD_PAYLOAD_BOUNDS", "Clipboard payload exceeds 4 MiB ceiling.");
  }
  if (!input.dndGrantedUris.includes(input.dndRequestedUri)) {
    throw new Lineageos24GapVerifierError(
      "ERR_DND_URI_GRANT_DENIED",
      `Drag-and-drop URI '${input.dndRequestedUri}' not in narrowed grant set.`,
    );
  }
  if (input.scaleFactor < 1.0 || input.scaleFactor > 3.0) {
    throw new Lineageos24GapVerifierError("ERR_A11Y_SCALE_OUT_OF_RANGE", `Scale factor ${input.scaleFactor} outside [1.0, 3.0].`);
  }
  const contrastRatio = computeWcagContrastRatio(input.fgRgb, input.bgRgb);
  const minContrast = input.highContrastMode ? 7.0 : 4.5;
  if (contrastRatio < minContrast) {
    throw new Lineageos24GapVerifierError(
      "ERR_A11Y_CONTRAST_TOO_LOW",
      `WCAG 2.1 contrast ratio ${contrastRatio.toFixed(2)} < required ${minContrast.toFixed(1)}.`,
    );
  }

  // Verify a11y node tree acyclicity & focusable descriptions
  const byId = new Map(input.a11yNodes.map((n) => [n.id, n]));
  let focusableNodeCount = 0;
  for (const node of input.a11yNodes) {
    if (node.focusable) {
      focusableNodeCount++;
      if (!node.contentDescription.trim()) {
        throw new Lineageos24GapVerifierError(
          "ERR_A11Y_MISSING_LABEL",
          `Focusable node '${node.id}' missing screen-reader contentDescription.`,
        );
      }
    }
    const visited = new Set<string>([node.id]);
    let cur = node.parentId;
    while (cur !== null) {
      if (visited.has(cur)) {
        throw new Lineageos24GapVerifierError("ERR_A11Y_TREE_CYCLE", `Cycle detected in a11y tree at '${cur}'.`);
      }
      visited.add(cur);
      cur = byId.get(cur)?.parentId ?? null;
    }
  }
  return { contrastRatio: Number(contrastRatio.toFixed(2)), focusableNodeCount };
}

export interface AudioMediaSandboxInput {
  channels: number;
  sampleRateHz: number;
  bitsPerSample: number;
  ringFrameCount: number;
  readFrameIdx: number;
  writeFrameIdx: number;
  codecPacket: Uint8Array;
  maxPacketBytes: number;
  bufferExecutable: boolean;
  seccompStrict: boolean;
  unsafeCRuntimeAllowed: boolean;
}

export function verifyAudioFlingerMediaCodecSandbox(
  input: AudioMediaSandboxInput,
): { ringBytes: number; packetBytes: number } {
  if (!input.seccompStrict || input.unsafeCRuntimeAllowed) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEDIA_SANDBOX_VIOLATION",
      "AudioFlinger/MediaCodec sandbox requires seccompStrict=true and unsafeCRuntimeAllowed=false.",
    );
  }
  if (input.bufferExecutable) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEDIA_BUFFER_WX_VIOLATION",
      "MediaCodec/AudioFlinger ring buffer must not be executable (W^X).",
    );
  }
  if (
    input.channels < 1 ||
    input.channels > 8 ||
    (input.bitsPerSample !== 16 && input.bitsPerSample !== 24 && input.bitsPerSample !== 32) ||
    input.sampleRateHz < 8000 ||
    input.sampleRateHz > 192000 ||
    input.ringFrameCount <= 0
  ) {
    throw new Lineageos24GapVerifierError("ERR_AUDIO_GEOMETRY_INVALID", "Invalid TinyALSA/AudioFlinger PCM geometry.");
  }
  const frameBytes = input.channels * (input.bitsPerSample / 8);
  const ringBytes = frameBytes * input.ringFrameCount;
  if (
    input.readFrameIdx < 0 ||
    input.writeFrameIdx < 0 ||
    input.readFrameIdx >= input.ringFrameCount ||
    input.writeFrameIdx >= input.ringFrameCount
  ) {
    throw new Lineageos24GapVerifierError(
      "ERR_AUDIO_RING_BOUNDS",
      `Ring indices read=${input.readFrameIdx}, write=${input.writeFrameIdx} outside [0, ${input.ringFrameCount}).`,
    );
  }
  // Check Annex-B NAL start code (00 00 00 01) and bounded packet size
  const pkt = input.codecPacket;
  if (pkt.length < 5 || pkt.length > input.maxPacketBytes) {
    throw new Lineageos24GapVerifierError(
      "ERR_MEDIACODEC_BUFFER_OVERFLOW",
      `MediaCodec packet size ${pkt.length} outside [5, ${input.maxPacketBytes}].`,
    );
  }
  if (pkt[0] !== 0 || pkt[1] !== 0 || pkt[2] !== 0 || pkt[3] !== 1) {
    throw new Lineageos24GapVerifierError("ERR_MEDIACODEC_BAD_ANNEXB", "MediaCodec packet missing Annex-B 00 00 00 01 framing.");
  }
  return { ringBytes, packetBytes: pkt.length };
}

function verifySurfaceL73ClipboardA11yAudioMedia(): SurfaceGapVerificationResult {
  const validClip: ClipboardA11yInput = {
    callerFocused: true,
    hasClipboardGrant: true,
    mimeType: "text/plain",
    payloadBytes: 512,
    dndGrantedUris: ["content://network.awai.files/doc/42"],
    dndRequestedUri: "content://network.awai.files/doc/42",
    highContrastMode: true,
    fgRgb: [255, 255, 255],
    bgRgb: [12, 16, 24],
    scaleFactor: 1.5,
    a11yNodes: [
      { id: "root", parentId: null, focusable: false, contentDescription: "" },
      { id: "btn-open", parentId: "root", focusable: true, contentDescription: "Open Manimani Workspace" },
    ],
  };
  const validAudio: AudioMediaSandboxInput = {
    channels: 2,
    sampleRateHz: 48000,
    bitsPerSample: 16,
    ringFrameCount: 4096,
    readFrameIdx: 256,
    writeFrameIdx: 1024,
    codecPacket: Buffer.from([0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1f]),
    maxPacketBytes: 65536,
    bufferExecutable: false,
    seccompStrict: true,
    unsafeCRuntimeAllowed: false,
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L7.3-pos-clipboard-dnd-wcag-a11y", () => {
      const r = verifyClipboardDndAndA11yContract(validClip);
      return `Verified permissioned clipboard/DnD + WCAG contrast=${r.contrastRatio}:1 + ${r.focusableNodeCount} a11y nodes`;
    }),
    runPositiveCheck("L7.3-pos-audioflinger-mediacodec-zero-c-sandbox", () => {
      const r = verifyAudioFlingerMediaCodecSandbox(validAudio);
      return `Verified TinyALSA ring=${r.ringBytes}B + MediaCodec Annex-B ${r.packetBytes}B zero-C sandbox`;
    }),
    runNegativeCheck("L7.3-neg-background-clipboard-read", "ERR_CLIPBOARD_PERMISSION_DENIED", () => {
      verifyClipboardDndAndA11yContract({ ...validClip, callerFocused: false });
    }),
    runNegativeCheck("L7.3-neg-credential-mime-blocked", "ERR_CLIPBOARD_SENSITIVE_MIME_BLOCKED", () => {
      verifyClipboardDndAndA11yContract({ ...validClip, mimeType: "application/x-awai-credential" });
    }),
    runNegativeCheck("L7.3-neg-wcag-low-contrast", "ERR_A11Y_CONTRAST_TOO_LOW", () => {
      verifyClipboardDndAndA11yContract({ ...validClip, fgRgb: [120, 120, 120], bgRgb: [100, 100, 100] });
    }),
    runNegativeCheck("L7.3-neg-mediacodec-overflow", "ERR_MEDIACODEC_BUFFER_OVERFLOW", () => {
      verifyAudioFlingerMediaCodecSandbox({ ...validAudio, maxPacketBytes: 4 });
    }),
    runNegativeCheck("L7.3-neg-audio-zero-c-sandbox-breach", "ERR_MEDIA_SANDBOX_VIOLATION", () => {
      verifyAudioFlingerMediaCodecSandbox({ ...validAudio, unsafeCRuntimeAllowed: true });
    }),
  ];

  return summarizeSurfaceChecks(
    "L7.3-clipboard-dnd-a11y-scaling",
    "L7",
    "clipboard-dnd-wcag-a11y+audioflinger-tinyalsa-mediacodec-zero-c-sandbox",
    checks,
    {
      codecPacketSha256: sha256Hex(validAudio.codecPacket),
    },
  );
}

// ===========================================================================
// 7. L8.1: SystemServer / Init .rc Service Parser + 5-Way Capability Grant
//    Intersection + AMS / WMS Process & Window Lifecycle State Machine
// ===========================================================================

export interface ParsedInitRcService {
  name: string;
  binaryPath: string;
  serviceClass: string;
  user: string;
  group: string;
  seclabel: string;
  capabilities: string[];
  disabled: boolean;
}

const FORBIDDEN_SERVICE_CAPS = new Set(["CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_DAC_OVERRIDE"]);

export function parseAndVerifyInitRcService(
  rcText: string,
  fiveWayLayers: {
    manifestCaps: readonly string[];
    selinuxCaps: readonly string[];
    greenCrossCaps: readonly string[];
    kotobaGrantCaps: readonly string[];
  },
  requestedCapability: string,
): { service: ParsedInitRcService; intersectedCapabilities: string[] } {
  const lines = rcText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
  if (lines.length === 0 || !lines[0].startsWith("service ")) {
    throw new Lineageos24GapVerifierError("ERR_INIT_RC_SYNTAX", "init.rc block must begin with 'service <name> <path>'.");
  }
  const headTokens = lines[0].split(/\s+/);
  if (headTokens.length < 3 || !headTokens[2].startsWith("/")) {
    throw new Lineageos24GapVerifierError("ERR_INIT_RC_SYNTAX", "Invalid service declaration in init.rc.");
  }
  const service: ParsedInitRcService = {
    name: headTokens[1],
    binaryPath: headTokens[2],
    serviceClass: "",
    user: "",
    group: "",
    seclabel: "",
    capabilities: [],
    disabled: false,
  };

  for (let i = 1; i < lines.length; i++) {
    const tokens = lines[i].split(/\s+/);
    const key = tokens[0];
    if (key === "class") service.serviceClass = tokens[1] ?? "";
    else if (key === "user") service.user = tokens[1] ?? "";
    else if (key === "group") service.group = tokens[1] ?? "";
    else if (key === "seclabel") service.seclabel = tokens[1] ?? "";
    else if (key === "capabilities") service.capabilities.push(...tokens.slice(1));
    else if (key === "disabled") service.disabled = true;
  }

  if (!service.user || service.user === "root") {
    throw new Lineageos24GapVerifierError(
      "ERR_INIT_RC_ROOT_FORBIDDEN",
      `init.rc service '${service.name}' must run as non-root user; got '${service.user}'.`,
    );
  }
  if (!/^u:r:[a-z0-9_]+:s0$/.test(service.seclabel)) {
    throw new Lineageos24GapVerifierError(
      "ERR_INIT_RC_SECLABEL_INVALID",
      `init.rc service '${service.name}' missing valid SELinux seclabel; got '${service.seclabel}'.`,
    );
  }
  for (const cap of service.capabilities) {
    if (FORBIDDEN_SERVICE_CAPS.has(cap)) {
      throw new Lineageos24GapVerifierError(
        "ERR_INIT_RC_CAPABILITY_ESCALATION",
        `init.rc service '${service.name}' requested prohibited capability '${cap}'.`,
      );
    }
  }

  // Five-way capability grant intersection:
  // init.rc ∩ manifest ∩ selinux ∩ greenCross ∩ kotoba.grant
  const sManifest = new Set(fiveWayLayers.manifestCaps);
  const sSelinux = new Set(fiveWayLayers.selinuxCaps);
  const sGreenCross = new Set(fiveWayLayers.greenCrossCaps);
  const sKotoba = new Set(fiveWayLayers.kotobaGrantCaps);
  const intersected = service.capabilities.filter(
    (c) => sManifest.has(c) && sSelinux.has(c) && sGreenCross.has(c) && sKotoba.has(c),
  );
  if (!intersected.includes(requestedCapability)) {
    throw new Lineageos24GapVerifierError(
      "ERR_FIVE_WAY_GRANT_DENIED",
      `Capability '${requestedCapability}' denied by five-way grant intersection.`,
    );
  }
  return { service, intersectedCapabilities: intersected };
}

export type ActivityState = "CREATED" | "STARTED" | "RESUMED" | "PAUSED" | "STOPPED" | "DESTROYED";

const LEGAL_ACTIVITY_TRANSITIONS = new Set<string>([
  "CREATED->STARTED",
  "STARTED->RESUMED",
  "RESUMED->PAUSED",
  "PAUSED->RESUMED",
  "PAUSED->STOPPED",
  "STOPPED->STARTED",
  "STOPPED->DESTROYED",
  "CREATED->DESTROYED",
]);

export function verifyAmsWmsLifecycleContract(input: {
  activityTransitions: Array<[ActivityState, ActivityState]>;
  oomAdj: number;
  windowType: "TYPE_APPLICATION" | "TYPE_APPLICATION_OVERLAY";
  overlayGrantApproved: boolean;
}): { transitionCount: number; oomAdj: number } {
  for (const [from, to] of input.activityTransitions) {
    if (!LEGAL_ACTIVITY_TRANSITIONS.has(`${from}->${to}`)) {
      throw new Lineageos24GapVerifierError(
        "ERR_AMS_ILLEGAL_TRANSITION",
        `Illegal AMS Activity lifecycle transition ${from}->${to}.`,
      );
    }
  }
  if (input.oomAdj < -1000 || input.oomAdj > 1001) {
    throw new Lineageos24GapVerifierError("ERR_AMS_OOM_ADJ_BOUNDS", `oom_adj ${input.oomAdj} out of [-1000, 1001].`);
  }
  if (input.windowType === "TYPE_APPLICATION_OVERLAY" && !input.overlayGrantApproved) {
    throw new Lineageos24GapVerifierError(
      "ERR_WMS_TAPJACKING_OVERLAY_DENIED",
      "WMS refused TYPE_APPLICATION_OVERLAY without explicit kotoba.grant overlay approval.",
    );
  }
  return { transitionCount: input.activityTransitions.length, oomAdj: input.oomAdj };
}

function verifySurfaceL81AmsWmsInitRc(): SurfaceGapVerificationResult {
  const validRc = [
    "service awai_system_broker /system/bin/awai_system_broker",
    "    class main",
    "    user system",
    "    group system",
    "    seclabel u:r:awai_system_broker:s0",
    "    capabilities CAP_IPC_LOCK CAP_WAKE_ALARM",
    "    disabled",
  ].join("\n");
  const fiveWay = {
    manifestCaps: ["CAP_IPC_LOCK", "CAP_WAKE_ALARM"],
    selinuxCaps: ["CAP_IPC_LOCK", "CAP_WAKE_ALARM"],
    greenCrossCaps: ["CAP_IPC_LOCK"],
    kotobaGrantCaps: ["CAP_IPC_LOCK"],
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L8.1-pos-init-rc-five-way-grant", () => {
      const r = parseAndVerifyInitRcService(validRc, fiveWay, "CAP_IPC_LOCK");
      return `Verified init.rc '${r.service.name}' (${r.service.seclabel}) intersected=[${r.intersectedCapabilities.join(",")}]`;
    }),
    runPositiveCheck("L8.1-pos-ams-wms-lifecycle", () => {
      const r = verifyAmsWmsLifecycleContract({
        activityTransitions: [
          ["CREATED", "STARTED"],
          ["STARTED", "RESUMED"],
          ["RESUMED", "PAUSED"],
          ["PAUSED", "STOPPED"],
          ["STOPPED", "DESTROYED"],
        ],
        oomAdj: 0,
        windowType: "TYPE_APPLICATION",
        overlayGrantApproved: false,
      });
      return `Verified ${r.transitionCount} AMS transitions & WMS anti-tapjacking`;
    }),
    runNegativeCheck("L8.1-neg-init-rc-cap-sys-admin", "ERR_INIT_RC_CAPABILITY_ESCALATION", () => {
      parseAndVerifyInitRcService(validRc.replace("CAP_WAKE_ALARM", "CAP_SYS_ADMIN"), fiveWay, "CAP_IPC_LOCK");
    }),
    runNegativeCheck("L8.1-neg-init-rc-root-user", "ERR_INIT_RC_ROOT_FORBIDDEN", () => {
      parseAndVerifyInitRcService(validRc.replace("user system", "user root"), fiveWay, "CAP_IPC_LOCK");
    }),
    runNegativeCheck("L8.1-neg-five-way-grant-narrowed", "ERR_FIVE_WAY_GRANT_DENIED", () => {
      // CAP_WAKE_ALARM is in init.rc/manifest/selinux but NOT in greenCross/kotobaGrant
      parseAndVerifyInitRcService(validRc, fiveWay, "CAP_WAKE_ALARM");
    }),
    runNegativeCheck("L8.1-neg-ams-illegal-transition", "ERR_AMS_ILLEGAL_TRANSITION", () => {
      verifyAmsWmsLifecycleContract({
        activityTransitions: [["DESTROYED", "RESUMED"]],
        oomAdj: 0,
        windowType: "TYPE_APPLICATION",
        overlayGrantApproved: false,
      });
    }),
    runNegativeCheck("L8.1-neg-wms-tapjacking-overlay", "ERR_WMS_TAPJACKING_OVERLAY_DENIED", () => {
      verifyAmsWmsLifecycleContract({
        activityTransitions: [["CREATED", "STARTED"]],
        oomAdj: 0,
        windowType: "TYPE_APPLICATION_OVERLAY",
        overlayGrantApproved: false,
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L8.1-ams-wms-window-lifecycle",
    "L8",
    "systemserver-init-rc-five-way-grant+ams-wms-lifecycle",
    checks,
    {
      initRcSha256: sha256Hex(validRc),
    },
  );
}

// ===========================================================================
// 8. L8.3: LineageOS 24 Trust / Privacy Guard + Netd / DoT (RFC 7858) /
//    eBPF Ingress-Egress Green-Cross (ADR-2608130100 egress-off default)
// ===========================================================================

// Classic eBPF 8-byte instruction encoding: [opcode:1][regs:1][off:2][imm:4]
const BPF_MOV64_IMM = 0xb7; // r0 = imm
const BPF_JMP_JEQ_IMM = 0x15; // if dst == imm goto +off
const BPF_EXIT = 0x95; // return r0

export function encodeEbpfInsn(opcode: number, dstReg: number, srcReg: number, off: number, imm: number): Buffer {
  const b = Buffer.alloc(8);
  b[0] = opcode & 0xff;
  b[1] = ((srcReg & 0x0f) << 4) | (dstReg & 0x0f);
  b.writeInt16LE(off, 2);
  b.writeInt32LE(imm, 4);
  return b;
}

export function buildGreenCrossDefaultDenyEbpfProgram(defaultReturnCode: 0 | 1): Buffer {
  // r0 = defaultReturnCode (0 = DROP egress-off); exit
  return Buffer.concat([
    encodeEbpfInsn(BPF_MOV64_IMM, 0, 0, 0, defaultReturnCode),
    encodeEbpfInsn(BPF_EXIT, 0, 0, 0, 0),
  ]);
}

export function verifyNetdDotAndEbpfGreenCross(input: {
  egressMode: "off" | "allowlist-only" | "on";
  dnsProtocol: "dot-tls13" | "plaintext-udp53";
  dnsPort: number;
  tlsVersion: "1.3" | "1.2";
  spkiPinSha256: string;
  reviewedProviderApproved: boolean;
  ebpfBytecode: Uint8Array;
  selinuxEnforcing: boolean;
  verifiedBootColor: "GREEN" | "YELLOW" | "ORANGE" | "RED";
  privacyGuardDefaultDeny: boolean;
}): { insnCount: number; defaultVerdict: "DROP"; trustState: "GREEN" } {
  if (!input.selinuxEnforcing || input.verifiedBootColor !== "GREEN" || !input.privacyGuardDefaultDeny) {
    throw new Lineageos24GapVerifierError(
      "ERR_LINEAGE_TRUST_DEGRADED",
      `LineageOS 24 Trust/Privacy Guard check failed (selinux=${input.selinuxEnforcing}, boot=${input.verifiedBootColor}, privacyGuard=${input.privacyGuardDefaultDeny}).`,
    );
  }
  if (input.egressMode !== "off") {
    throw new Lineageos24GapVerifierError(
      "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      `ADR-2608130100 requires default egress='off'; refused '${input.egressMode}'.`,
    );
  }
  if (!input.reviewedProviderApproved) {
    throw new Lineageos24GapVerifierError(
      "ERR_GREEN_CROSS_UNREVIEWED_PROVIDER",
      "ADR-2608130100 refuses unreviewed egress/DNS provider fallback.",
    );
  }
  if (input.dnsProtocol !== "dot-tls13" || input.dnsPort !== 853 || input.tlsVersion !== "1.3" || !/^[0-9a-f]{64}$/.test(input.spkiPinSha256)) {
    throw new Lineageos24GapVerifierError(
      "ERR_NETD_DOT_POLICY_VIOLATION",
      `Netd requires DNS-over-TLS RFC 7858 port 853 TLS 1.3 with 64-hex SPKI pin; got proto=${input.dnsProtocol} port=${input.dnsPort} tls=${input.tlsVersion}.`,
    );
  }

  // Verify eBPF cgroup egress filter bytecode
  const prog = Buffer.from(input.ebpfBytecode);
  if (prog.length < 16 || prog.length % 8 !== 0) {
    throw new Lineageos24GapVerifierError("ERR_EBPF_BAD_LENGTH", "eBPF bytecode must be 8-byte aligned and >= 16 bytes.");
  }
  const insnCount = prog.length / 8;
  let lastR0Imm: number | null = null;
  let sawExit = false;

  for (let i = 0; i < insnCount; i++) {
    const base = i * 8;
    const op = prog[base];
    const dstReg = prog[base + 1] & 0x0f;
    const off = prog.readInt16LE(base + 2);
    const imm = prog.readInt32LE(base + 4);

    if (op === BPF_JMP_JEQ_IMM) {
      if (off < 0 || i + 1 + off >= insnCount) {
        throw new Lineageos24GapVerifierError("ERR_EBPF_UNSAFE_JUMP", `eBPF backward or out-of-bounds jump at insn ${i}.`);
      }
    } else if (op === BPF_MOV64_IMM) {
      if (dstReg === 0) lastR0Imm = imm;
    } else if (op === BPF_EXIT) {
      sawExit = true;
    } else {
      throw new Lineageos24GapVerifierError("ERR_EBPF_ILLEGAL_OPCODE", `Unsupported/unverified eBPF opcode 0x${op.toString(16)}.`);
    }
  }

  if (!sawExit || prog[(insnCount - 1) * 8] !== BPF_EXIT) {
    throw new Lineageos24GapVerifierError("ERR_EBPF_MISSING_EXIT", "eBPF program must terminate with BPF_EXIT (0x95).");
  }
  if (lastR0Imm !== 0) {
    throw new Lineageos24GapVerifierError(
      "ERR_EBPF_NOT_DEFAULT_DROP",
      `Green-Cross egress-off eBPF filter must return 0 (DROP); got r0=${String(lastR0Imm)}.`,
    );
  }

  return { insnCount, defaultVerdict: "DROP", trustState: "GREEN" };
}

function verifySurfaceL83LineageTrustNetdEbpf(): SurfaceGapVerificationResult {
  const dropProg = buildGreenCrossDefaultDenyEbpfProgram(0);
  const allowProg = buildGreenCrossDefaultDenyEbpfProgram(1);
  const validInput = {
    egressMode: "off" as const,
    dnsProtocol: "dot-tls13" as const,
    dnsPort: 853,
    tlsVersion: "1.3" as const,
    spkiPinSha256: sha256Hex("awai-dot-resolver-spki-v1"),
    reviewedProviderApproved: true,
    ebpfBytecode: dropProg,
    selinuxEnforcing: true,
    verifiedBootColor: "GREEN" as const,
    privacyGuardDefaultDeny: true,
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L8.3-pos-trust-dot-ebpf-egress-off", () => {
      const r = verifyNetdDotAndEbpfGreenCross(validInput);
      return `Verified Trust=${r.trustState} + DoT TLS 1.3:853 + ${r.insnCount}-insn eBPF verdict=${r.defaultVerdict}`;
    }),
    runNegativeCheck("L8.3-neg-plaintext-dns53-fallback", "ERR_NETD_DOT_POLICY_VIOLATION", () => {
      verifyNetdDotAndEbpfGreenCross({ ...validInput, dnsProtocol: "plaintext-udp53", dnsPort: 53 });
    }),
    runNegativeCheck("L8.3-neg-ebpf-default-allow-rejected", "ERR_EBPF_NOT_DEFAULT_DROP", () => {
      verifyNetdDotAndEbpfGreenCross({ ...validInput, ebpfBytecode: allowProg });
    }),
    runNegativeCheck("L8.3-neg-ebpf-backward-loop-rejected", "ERR_EBPF_UNSAFE_JUMP", () => {
      const badLoop = Buffer.concat([
        encodeEbpfInsn(BPF_JMP_JEQ_IMM, 1, 0, -1, 0),
        encodeEbpfInsn(BPF_MOV64_IMM, 0, 0, 0, 0),
        encodeEbpfInsn(BPF_EXIT, 0, 0, 0, 0),
      ]);
      verifyNetdDotAndEbpfGreenCross({ ...validInput, ebpfBytecode: badLoop });
    }),
    runNegativeCheck("L8.3-neg-trust-selinux-permissive", "ERR_LINEAGE_TRUST_DEGRADED", () => {
      verifyNetdDotAndEbpfGreenCross({ ...validInput, selinuxEnforcing: false });
    }),
    runNegativeCheck("L8.3-neg-unreviewed-provider", "ERR_GREEN_CROSS_UNREVIEWED_PROVIDER", () => {
      verifyNetdDotAndEbpfGreenCross({ ...validInput, reviewedProviderApproved: false });
    }),
  ];

  return summarizeSurfaceChecks(
    "L8.3-lineage-sdk-trust-privacy",
    "L8",
    "lineage-trust-privacy-guard+netd-dot-tls13+ebpf-greencross-egress-off",
    checks,
    {
      ebpfDropBytecodeSha256: sha256Hex(dropProg),
    },
  );
}

// ===========================================================================
// 9. L8.4: PackageManager / APEX ZIP Container + Signature Gate
//    + Seedvault Encrypted Backup + LineageOS CrAU A/B Signed OTA Payload
// ===========================================================================

export interface ZipEntryInput {
  name: string;
  data: Uint8Array;
}

export function buildStoredZipArchive(entries: readonly ZipEntryInput[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const dataBuf = Buffer.from(entry.data);
    const crc = computeIeeeCrc32(dataBuf);

    // Local File Header (30 bytes + name)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // PK\x03\x04
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(0, 6); // flags
    lfh.writeUInt16LE(0, 8); // compression = STORE
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(dataBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    // Central Directory Header (46 bytes + name)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); // PK\x01\x02
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(0, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(dataBuf.length, 20);
    cdh.writeUInt32LE(dataBuf.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);

    localParts.push(lfh, nameBuf, dataBuf);
    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + dataBuf.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // PK\x05\x06
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

export function verifyApexZipAndSignatureGate(input: {
  zipBytes: Uint8Array;
  signatureBase64: string;
  signerSpkiDer: Buffer;
  trustedSpkiSha256: string;
  minApexVersion: number;
}): { apexName: string; apexVersion: number; entryCount: number } {
  const buf = Buffer.from(input.zipBytes);
  if (buf.length < 22) {
    throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_TRUNCATED", "APEX ZIP shorter than 22-byte EOCD.");
  }
  const eocdOff = buf.length - 22;
  if (buf.readUInt32LE(eocdOff) !== 0x06054b50) {
    throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_BAD_EOCD", "APEX ZIP missing EOCD PK\\x05\\x06 magic.");
  }

  if (sha256Hex(input.signerSpkiDer) !== input.trustedSpkiSha256) {
    throw new Lineageos24GapVerifierError("ERR_APEX_UNTRUSTED_SIGNER", "APEX signer SPKI does not match pinned trust root.");
  }
  if (!ed25519Verify(buf, input.signerSpkiDer, Buffer.from(input.signatureBase64, "base64"))) {
    throw new Lineageos24GapVerifierError("ERR_APEX_BAD_SIGNATURE", "APEX Ed25519 signature verification failed.");
  }

  const entryCount = buf.readUInt16LE(eocdOff + 10);
  const cdSize = buf.readUInt32LE(eocdOff + 12);
  const cdOff = buf.readUInt32LE(eocdOff + 16);
  if (cdOff + cdSize !== eocdOff) {
    throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_CD_MISMATCH", "APEX ZIP Central Directory bounds mismatch.");
  }

  let cursor = cdOff;
  let manifestJson: { name?: string; version?: number } | null = null;
  for (let i = 0; i < entryCount; i++) {
    if (cursor + 46 > eocdOff || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_BAD_CD", "Corrupt Central Directory entry.");
    }
    const cdCrc = buf.readUInt32LE(cursor + 16);
    const compSize = buf.readUInt32LE(cursor + 20);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const lfhOff = buf.readUInt32LE(cursor + 42);
    const name = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen;

    if (name.startsWith("/") || name.includes("..")) {
      throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_PATH_TRAVERSAL", `APEX ZIP refused unsafe path '${name}'.`);
    }
    if (lfhOff + 30 + nameLen + compSize > cdOff || buf.readUInt32LE(lfhOff) !== 0x04034b50) {
      throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_BAD_LFH", `Corrupt Local File Header for '${name}'.`);
    }
    const data = buf.subarray(lfhOff + 30 + nameLen, lfhOff + 30 + nameLen + compSize);
    if (computeIeeeCrc32(data) !== cdCrc) {
      throw new Lineageos24GapVerifierError("ERR_APEX_ZIP_CRC_MISMATCH", `CRC-32 mismatch on APEX entry '${name}'.`);
    }
    if (name === "apex_manifest.json") {
      manifestJson = JSON.parse(data.toString("utf8")) as { name?: string; version?: number };
    }
  }

  if (!manifestJson?.name || typeof manifestJson.version !== "number") {
    throw new Lineageos24GapVerifierError("ERR_APEX_MANIFEST_MISSING", "APEX container missing valid apex_manifest.json.");
  }
  if (manifestJson.version < input.minApexVersion) {
    throw new Lineageos24GapVerifierError(
      "ERR_APEX_VERSION_DOWNGRADE",
      `APEX '${manifestJson.name}' version ${manifestJson.version} < minimum ${input.minApexVersion}.`,
    );
  }
  return { apexName: manifestJson.name, apexVersion: manifestJson.version, entryCount };
}

export function buildCrAuOtaPayloadHeader(input: {
  majorVersion?: number;
  buildTimestamp: number;
  targetSlot: "a" | "b";
  manifestDigestHex: string;
}): Buffer {
  const manifestBody = Buffer.from(
    JSON.stringify({
      buildTimestamp: input.buildTimestamp,
      targetSlot: input.targetSlot,
      manifestDigestHex: input.manifestDigestHex,
    }),
    "utf8",
  );
  const hdr = Buffer.alloc(24 + manifestBody.length);
  Buffer.from("CrAU", "ascii").copy(hdr, 0);
  hdr.writeBigUInt64LE(BigInt(input.majorVersion ?? 2), 4);
  hdr.writeBigUInt64LE(BigInt(manifestBody.length), 12);
  hdr.writeUInt32LE(0, 20);
  manifestBody.copy(hdr, 24);
  return hdr;
}

export function verifySeedvaultAndCrAuOta(input: {
  seedvaultEnv: FscryptV2Envelope;
  seedvaultPlaintextSha256: string;
  otaHeaderBytes: Uint8Array;
  otaSignatureBase64: string;
  otaSignerSpkiDer: Buffer;
  trustedOtaSpkiSha256: string;
  currentActiveSlot: "a" | "b";
  minBuildTimestamp: number;
}): { otaTargetSlot: "a" | "b"; otaBuildTimestamp: number } {
  verifyFscryptV2Envelope("seedvault-mnemonic-hkdf-v1", input.seedvaultEnv, input.seedvaultPlaintextSha256);

  const ota = Buffer.from(input.otaHeaderBytes);
  if (ota.length < 24 || ota.subarray(0, 4).toString("ascii") !== "CrAU") {
    throw new Lineageos24GapVerifierError("ERR_OTA_BAD_MAGIC", "LineageOS A/B OTA payload missing 'CrAU' magic.");
  }
  const major = Number(ota.readBigUInt64LE(4));
  if (major !== 2) {
    throw new Lineageos24GapVerifierError("ERR_OTA_UNSUPPORTED_VERSION", `Expected CrAU major=2, got ${major}.`);
  }
  if (sha256Hex(input.otaSignerSpkiDer) !== input.trustedOtaSpkiSha256) {
    throw new Lineageos24GapVerifierError("ERR_OTA_UNTRUSTED_SIGNER", "OTA signer SPKI does not match pinned trust root.");
  }
  if (!ed25519Verify(ota, input.otaSignerSpkiDer, Buffer.from(input.otaSignatureBase64, "base64"))) {
    throw new Lineageos24GapVerifierError("ERR_OTA_BAD_SIGNATURE", "OTA Ed25519 signature verification failed.");
  }

  const manifestLen = Number(ota.readBigUInt64LE(12));
  const manifest = JSON.parse(ota.subarray(24, 24 + manifestLen).toString("utf8")) as {
    buildTimestamp: number;
    targetSlot: "a" | "b";
  };
  if (manifest.buildTimestamp < input.minBuildTimestamp) {
    throw new Lineageos24GapVerifierError(
      "ERR_OTA_TIMESTAMP_ROLLBACK",
      `OTA buildTimestamp ${manifest.buildTimestamp} < floor ${input.minBuildTimestamp}.`,
    );
  }
  if (manifest.targetSlot === input.currentActiveSlot) {
    throw new Lineageos24GapVerifierError(
      "ERR_OTA_TARGET_SLOT_ACTIVE",
      `A/B OTA targetSlot '${manifest.targetSlot}' must differ from active slot '${input.currentActiveSlot}'.`,
    );
  }
  return { otaTargetSlot: manifest.targetSlot, otaBuildTimestamp: manifest.buildTimestamp };
}

function verifySurfaceL84ApexSeedvaultOta(): SurfaceGapVerificationResult {
  const apexSigner = deriveDeterministicEd25519Signer("apex-release-signer-v1");
  const rogueSigner = deriveDeterministicEd25519Signer("apex-rogue-signer");
  const otaSigner = deriveDeterministicEd25519Signer("lineage-ota-signer-v1");

  const validApexZip = buildStoredZipArchive([
    { name: "apex_manifest.json", data: Buffer.from(JSON.stringify({ name: "com.android.runtime", version: 360000100 })) },
    { name: "apex_payload.img", data: Buffer.from("aiueos-apex-ext4-ro-payload-v1") },
  ]);
  const validApexSig = ed25519Sign(validApexZip, apexSigner).toString("base64");

  const backupPlaintext = Buffer.from("seedvault-snapshot:v1:apps=12", "utf8");
  const backupSha = sha256Hex(backupPlaintext);
  const seedvaultEnv = encryptFscryptV2Envelope("seedvault-mnemonic-hkdf-v1", "seedvault:chunk:0", backupPlaintext);

  const validOta = buildCrAuOtaPayloadHeader({
    buildTimestamp: 1797292800,
    targetSlot: "b",
    manifestDigestHex: sha256Hex(validApexZip),
  });
  const validOtaSig = ed25519Sign(validOta, otaSigner).toString("base64");

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L8.4-pos-apex-zip-signature-gate", () => {
      const r = verifyApexZipAndSignatureGate({
        zipBytes: validApexZip,
        signatureBase64: validApexSig,
        signerSpkiDer: apexSigner.spkiDer,
        trustedSpkiSha256: apexSigner.spkiSha256,
        minApexVersion: 360000000,
      });
      return `Verified APEX ${r.apexName}@${r.apexVersion} (${r.entryCount} ZIP entries, CRC-32 + Ed25519)`;
    }),
    runPositiveCheck("L8.4-pos-seedvault-and-crau-ab-ota", () => {
      const r = verifySeedvaultAndCrAuOta({
        seedvaultEnv,
        seedvaultPlaintextSha256: backupSha,
        otaHeaderBytes: validOta,
        otaSignatureBase64: validOtaSig,
        otaSignerSpkiDer: otaSigner.spkiDer,
        trustedOtaSpkiSha256: otaSigner.spkiSha256,
        currentActiveSlot: "a",
        minBuildTimestamp: 1797200000,
      });
      return `Verified Seedvault AES-256-GCM + CrAU v2 A/B OTA -> slot ${r.otaTargetSlot}`;
    }),
    runNegativeCheck("L8.4-neg-apex-zip-crc-tamper", "ERR_APEX_ZIP_CRC_MISMATCH", () => {
      const tampered = Buffer.from(validApexZip);
      // Corrupt payload byte after LFH + name, re-sign with valid key to prove ZIP CRC-32 itself catches tamper
      const idx = tampered.indexOf("aiueos-apex-ext4");
      tampered[idx] ^= 0x01;
      const resigned = ed25519Sign(tampered, apexSigner).toString("base64");
      verifyApexZipAndSignatureGate({
        zipBytes: tampered,
        signatureBase64: resigned,
        signerSpkiDer: apexSigner.spkiDer,
        trustedSpkiSha256: apexSigner.spkiSha256,
        minApexVersion: 360000000,
      });
    }),
    runNegativeCheck("L8.4-neg-apex-zip-path-traversal", "ERR_APEX_ZIP_PATH_TRAVERSAL", () => {
      const evilZip = buildStoredZipArchive([
        { name: "../system/evil.so", data: Buffer.from("evil") },
      ]);
      verifyApexZipAndSignatureGate({
        zipBytes: evilZip,
        signatureBase64: ed25519Sign(evilZip, apexSigner).toString("base64"),
        signerSpkiDer: apexSigner.spkiDer,
        trustedSpkiSha256: apexSigner.spkiSha256,
        minApexVersion: 1,
      });
    }),
    runNegativeCheck("L8.4-neg-apex-version-downgrade", "ERR_APEX_VERSION_DOWNGRADE", () => {
      verifyApexZipAndSignatureGate({
        zipBytes: validApexZip,
        signatureBase64: validApexSig,
        signerSpkiDer: apexSigner.spkiDer,
        trustedSpkiSha256: apexSigner.spkiSha256,
        minApexVersion: 370000000,
      });
    }),
    runNegativeCheck("L8.4-neg-apex-untrusted-signer", "ERR_APEX_UNTRUSTED_SIGNER", () => {
      verifyApexZipAndSignatureGate({
        zipBytes: validApexZip,
        signatureBase64: ed25519Sign(validApexZip, rogueSigner).toString("base64"),
        signerSpkiDer: rogueSigner.spkiDer,
        trustedSpkiSha256: apexSigner.spkiSha256,
        minApexVersion: 1,
      });
    }),
    runNegativeCheck("L8.4-neg-ota-timestamp-rollback", "ERR_OTA_TIMESTAMP_ROLLBACK", () => {
      verifySeedvaultAndCrAuOta({
        seedvaultEnv,
        seedvaultPlaintextSha256: backupSha,
        otaHeaderBytes: validOta,
        otaSignatureBase64: validOtaSig,
        otaSignerSpkiDer: otaSigner.spkiDer,
        trustedOtaSpkiSha256: otaSigner.spkiSha256,
        currentActiveSlot: "a",
        minBuildTimestamp: 1800000000,
      });
    }),
  ];

  return summarizeSurfaceChecks(
    "L8.4-seedvault-lineage-updater",
    "L8",
    "apex-zip-crc32-signature-gate+seedvault-aes256gcm+crau-ab-ota",
    checks,
    {
      apexZipSha256: sha256Hex(validApexZip),
      otaHeaderSha256: sha256Hex(validOta),
    },
  );
}

// ===========================================================================
// 10. L9.2: Itonami Store Signed Content-Addressed DAG-CBOR CIDv1 Admission
// ===========================================================================

export interface ItonamiStoreManifest {
  schema: "itonami.store-package-manifest.v1";
  packageId: string;
  versionCode: number;
  payloadSha256: string;
  declaredCapabilities: string[];
  egressMode: "off" | "allowlist-only" | "on";
  reviewedProvider: boolean;
  publisherSpkiSha256: string;
}

export function verifyItonamiStoreAdmission(input: {
  manifest: ItonamiStoreManifest;
  claimedManifestCid: string;
  payloadBytes: Uint8Array;
  signatureBase64: string;
  publisherSpkiDer: Buffer;
  trustedPublisherSpkiSha256s: readonly string[];
  revokedPublisherSpkiSha256s: readonly string[];
  allowedCapabilityBudget: readonly string[];
  minVersionCode: number;
}): { manifestCid: string; packageId: string; versionCode: number } {
  const pubSha = sha256Hex(input.publisherSpkiDer);
  if (input.revokedPublisherSpkiSha256s.includes(pubSha)) {
    throw new Lineageos24GapVerifierError("ERR_STORE_PUBLISHER_REVOKED", "Publisher signing key is revoked in CRL.");
  }
  if (!input.trustedPublisherSpkiSha256s.includes(pubSha) || input.manifest.publisherSpkiSha256 !== pubSha) {
    throw new Lineageos24GapVerifierError("ERR_STORE_UNTRUSTED_PUBLISHER", "Untrusted or mismatched store publisher key.");
  }

  const computed = computeDagCborCidV1(input.manifest as unknown as DagCborValue);
  if (computed.cid !== input.claimedManifestCid) {
    throw new Lineageos24GapVerifierError(
      "ERR_STORE_CID_MISMATCH",
      `Store manifest CID mismatch: claimed=${input.claimedManifestCid}, computed=${computed.cid}.`,
    );
  }
  if (!ed25519Verify(computed.cborBytes, input.publisherSpkiDer, Buffer.from(input.signatureBase64, "base64"))) {
    throw new Lineageos24GapVerifierError("ERR_STORE_BAD_SIGNATURE", "Store manifest Ed25519 signature invalid.");
  }
  if (sha256Hex(input.payloadBytes) !== input.manifest.payloadSha256) {
    throw new Lineageos24GapVerifierError("ERR_STORE_PAYLOAD_TAMPER", "Application payload SHA-256 mismatch.");
  }
  if (input.manifest.versionCode < input.minVersionCode) {
    throw new Lineageos24GapVerifierError("ERR_STORE_VERSION_DOWNGRADE", "Store package versionCode downgrade refused.");
  }
  if (input.manifest.egressMode !== "off" || !input.manifest.reviewedProvider) {
    throw new Lineageos24GapVerifierError("ERR_GREEN_CROSS_EGRESS_FORBIDDEN", "Store package violates Green-Cross default egress-off.");
  }
  const budget = new Set(input.allowedCapabilityBudget);
  for (const cap of input.manifest.declaredCapabilities) {
    if (!budget.has(cap)) {
      throw new Lineageos24GapVerifierError(
        "ERR_STORE_CAPABILITY_ESCALATION",
        `Store package declared capability '${cap}' outside allowed budget.`,
      );
    }
  }
  return { manifestCid: computed.cid, packageId: input.manifest.packageId, versionCode: input.manifest.versionCode };
}

function verifySurfaceL92ItonamiStoreSignedCid(): SurfaceGapVerificationResult {
  const pubSigner = deriveDeterministicEd25519Signer("itonami-store-pub-v1");
  const revokedSigner = deriveDeterministicEd25519Signer("itonami-store-pub-revoked");
  const payloadBytes = Buffer.from("kotoba-kexe-signed-app-bundle:network.awai.notes:v204", "utf8");
  const manifest: ItonamiStoreManifest = {
    schema: "itonami.store-package-manifest.v1",
    packageId: "network.awai.notes",
    versionCode: 204,
    payloadSha256: sha256Hex(payloadBytes),
    declaredCapabilities: ["storage.scoped", "ui.surface"],
    egressMode: "off",
    reviewedProvider: true,
    publisherSpkiSha256: pubSigner.spkiSha256,
  };
  const sealed = computeDagCborCidV1(manifest as unknown as DagCborValue);
  const sig = ed25519Sign(sealed.cborBytes, pubSigner).toString("base64");

  const baseInput = {
    manifest,
    claimedManifestCid: sealed.cid,
    payloadBytes,
    signatureBase64: sig,
    publisherSpkiDer: pubSigner.spkiDer,
    trustedPublisherSpkiSha256s: [pubSigner.spkiSha256],
    revokedPublisherSpkiSha256s: [revokedSigner.spkiSha256],
    allowedCapabilityBudget: ["storage.scoped", "ui.surface", "clipboard.focused"],
    minVersionCode: 200,
  };

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L9.2-pos-signed-cid-store-admission", () => {
      const r = verifyItonamiStoreAdmission(baseInput);
      return `Admitted ${r.packageId}@${r.versionCode} CID=${r.manifestCid}`;
    }),
    runNegativeCheck("L9.2-neg-payload-tamper", "ERR_STORE_PAYLOAD_TAMPER", () => {
      verifyItonamiStoreAdmission({ ...baseInput, payloadBytes: Buffer.from("tampered-kexe") });
    }),
    runNegativeCheck("L9.2-neg-revoked-publisher", "ERR_STORE_PUBLISHER_REVOKED", () => {
      const revManifest = { ...manifest, publisherSpkiSha256: revokedSigner.spkiSha256 };
      const revSealed = computeDagCborCidV1(revManifest as unknown as DagCborValue);
      verifyItonamiStoreAdmission({
        ...baseInput,
        manifest: revManifest,
        claimedManifestCid: revSealed.cid,
        signatureBase64: ed25519Sign(revSealed.cborBytes, revokedSigner).toString("base64"),
        publisherSpkiDer: revokedSigner.spkiDer,
      });
    }),
    runNegativeCheck("L9.2-neg-capability-escalation", "ERR_STORE_CAPABILITY_ESCALATION", () => {
      const escManifest = { ...manifest, declaredCapabilities: ["storage.scoped", "root.raw_disk"] };
      const escSealed = computeDagCborCidV1(escManifest as unknown as DagCborValue);
      verifyItonamiStoreAdmission({
        ...baseInput,
        manifest: escManifest,
        claimedManifestCid: escSealed.cid,
        signatureBase64: ed25519Sign(escSealed.cborBytes, pubSigner).toString("base64"),
      });
    }),
    runNegativeCheck("L9.2-neg-forged-signature", "ERR_STORE_BAD_SIGNATURE", () => {
      verifyItonamiStoreAdmission({ ...baseInput, signatureBase64: Buffer.alloc(64, 0xaa).toString("base64") });
    }),
  ];

  return summarizeSurfaceChecks(
    "L9.2-itonami-store-signed-cid",
    "L9",
    "itonami-store-dag-cbor-cidv1+ed25519-publisher-crl+capability-budget",
    checks,
    {
      storeManifestCid: sealed.cid,
    },
  );
}

// ===========================================================================
// 11. L9.3: Manimani Bots Workspace OSDK Entities & Signed Decision Receipt Chain
// ===========================================================================

export interface ManimaniDecisionReceiptRecord {
  schema: "manimani.decision-receipt.v1";
  spaceId: string;
  botDotId: string;
  triageItemId: string;
  inlineArtifactCid: string;
  prevReceiptCid: string | null;
  actorKind: "agent" | "owner";
  requiresOwner: boolean;
  ownerApprovalVerified: boolean;
  egressMode: "off" | "on";
  decision: "admit" | "hold" | "refuse";
  receiptCid: string;
  signatureBase64: string;
}

export function sealManimaniDecisionReceipt(
  body: Omit<ManimaniDecisionReceiptRecord, "receiptCid" | "signatureBase64">,
  signer: DeterministicEd25519Signer,
): ManimaniDecisionReceiptRecord {
  const sealed = computeDagCborCidV1(body as unknown as DagCborValue);
  const sig = ed25519Sign(sealed.cborBytes, signer).toString("base64");
  return { ...body, receiptCid: sealed.cid, signatureBase64: sig };
}

export function verifyManimaniDecisionLedgerChain(
  chain: readonly ManimaniDecisionReceiptRecord[],
  signerSpkiDer: Buffer,
): { chainLength: number; headCid: string } {
  if (chain.length === 0) {
    throw new Lineageos24GapVerifierError("ERR_MANIMANI_EMPTY_LEDGER", "Manimani Decision Ledger chain cannot be empty.");
  }

  let expectedPrev: string | null = null;
  for (let i = 0; i < chain.length; i++) {
    const rec = chain[i];
    // ADR-0093 zero-secret scan on every Manimani receipt
    try {
      assertNoSecretMaterialInReceipt(rec);
    } catch {
      throw new Lineageos24GapVerifierError("ERR_RECEIPT_SECRET_LEAK", `Secret material leaked into Manimani receipt ${i}.`);
    }
    if (rec.egressMode !== "off") {
      throw new Lineageos24GapVerifierError("ERR_GREEN_CROSS_EGRESS_FORBIDDEN", "Manimani workspace must enforce egress='off'.");
    }
    if (rec.prevReceiptCid !== expectedPrev) {
      throw new Lineageos24GapVerifierError(
        "ERR_MANIMANI_CHAIN_BROKEN",
        `Manimani receipt ${i} prevReceiptCid=${String(rec.prevReceiptCid)} !== expected ${String(expectedPrev)}.`,
      );
    }
    if (rec.requiresOwner && rec.actorKind !== "owner" && rec.decision === "admit") {
      throw new Lineageos24GapVerifierError(
        "ERR_MANIMANI_OWNER_GATE_BYPASS",
        `Agent cannot self-approve requiresOwner=true Manimani decision '${rec.triageItemId}'.`,
      );
    }
    const { receiptCid, signatureBase64, ...body } = rec;
    const recomputed = computeDagCborCidV1(body as unknown as DagCborValue);
    if (recomputed.cid !== receiptCid) {
      throw new Lineageos24GapVerifierError(
        "ERR_MANIMANI_RECEIPT_CID_MISMATCH",
        `Manimani receipt ${i} CID tamper detected.`,
      );
    }
    if (!ed25519Verify(recomputed.cborBytes, signerSpkiDer, Buffer.from(signatureBase64, "base64"))) {
      throw new Lineageos24GapVerifierError(
        "ERR_MANIMANI_BAD_SIGNATURE",
        `Manimani receipt ${i} Ed25519 signature invalid.`,
      );
    }
    expectedPrev = receiptCid;
  }

  return { chainLength: chain.length, headCid: chain[chain.length - 1].receiptCid };
}

function verifySurfaceL93ManimaniBotsWorkspace(): SurfaceGapVerificationResult {
  const ledgerSigner = deriveDeterministicEd25519Signer("manimani-ledger-signer-v1");
  const artifactCid = computeDagCborCidV1({
    schema: "manimani.inline-artifact.v1",
    kind: "readiness-diff",
    surfaceCount: 36,
  }).cid;

  const rec1 = sealManimaniDecisionReceipt(
    {
      schema: "manimani.decision-receipt.v1",
      spaceId: "space-awai-p5-7735hs",
      botDotId: "dot-gap-verifier",
      triageItemId: "triage-pre-hw-gates",
      inlineArtifactCid: artifactCid,
      prevReceiptCid: null,
      actorKind: "agent",
      requiresOwner: false,
      ownerApprovalVerified: false,
      egressMode: "off",
      decision: "admit",
    },
    ledgerSigner,
  );
  const rec2 = sealManimaniDecisionReceipt(
    {
      schema: "manimani.decision-receipt.v1",
      spaceId: "space-awai-p5-7735hs",
      botDotId: "dot-physical-handoff",
      triageItemId: "triage-physical-7735hs-gate",
      inlineArtifactCid: artifactCid,
      prevReceiptCid: rec1.receiptCid,
      actorKind: "agent",
      requiresOwner: true,
      ownerApprovalVerified: false,
      egressMode: "off",
      decision: "hold",
    },
    ledgerSigner,
  );

  const checks: GapVectorCheckResult[] = [
    runPositiveCheck("L9.3-pos-manimani-decision-ledger-chain", () => {
      const r = verifyManimaniDecisionLedgerChain([rec1, rec2], ledgerSigner.spkiDer);
      return `Verified ${r.chainLength}-step signed Manimani Decision Ledger head=${r.headCid}`;
    }),
    runNegativeCheck("L9.3-neg-agent-self-approves-owner-gate", "ERR_MANIMANI_OWNER_GATE_BYPASS", () => {
      const illegal = sealManimaniDecisionReceipt(
        {
          schema: "manimani.decision-receipt.v1",
          spaceId: "space-awai-p5-7735hs",
          botDotId: "dot-physical-handoff",
          triageItemId: "triage-physical-7735hs-gate",
          inlineArtifactCid: artifactCid,
          prevReceiptCid: rec1.receiptCid,
          actorKind: "agent",
          requiresOwner: true,
          ownerApprovalVerified: false,
          egressMode: "off",
          decision: "admit",
        },
        ledgerSigner,
      );
      verifyManimaniDecisionLedgerChain([rec1, illegal], ledgerSigner.spkiDer);
    }),
    runNegativeCheck("L9.3-neg-broken-prev-receipt-chain", "ERR_MANIMANI_CHAIN_BROKEN", () => {
      const broken = sealManimaniDecisionReceipt(
        {
          schema: "manimani.decision-receipt.v1",
          spaceId: "space-awai-p5-7735hs",
          botDotId: "dot-physical-handoff",
          triageItemId: "triage-physical-7735hs-gate",
          inlineArtifactCid: artifactCid,
          prevReceiptCid: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          actorKind: "agent",
          requiresOwner: true,
          ownerApprovalVerified: false,
          egressMode: "off",
          decision: "hold",
        },
        ledgerSigner,
      );
      verifyManimaniDecisionLedgerChain([rec1, broken], ledgerSigner.spkiDer);
    }),
    runNegativeCheck("L9.3-neg-secret-leak-in-receipt", "ERR_RECEIPT_SECRET_LEAK", () => {
      const leaked = {
        ...rec1,
        triageItemId: ["-----", "BEGIN ", "PRIVATE", " KEY", "-----"].join(""),
      };
      verifyManimaniDecisionLedgerChain([leaked], ledgerSigner.spkiDer);
    }),
  ];

  return summarizeSurfaceChecks(
    "L9.3-manimani-bots-workspace",
    "L9",
    "manimani-bots-osdk-decision-ledger+requires-owner-isolation+adr0093",
    checks,
    {
      ledgerHeadCid: rec2.receiptCid,
      inlineArtifactCid: artifactCid,
    },
  );
}

// ===========================================================================
// Orchestrator, Post-Seal Verifier & Fail-Closed CLI
// ===========================================================================

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return RETIRED_LINUX_VM_TOKENS.some((tok) => lower === tok || lower.includes(tok)) || lower.includes("linux");
}

function isForbiddenPhysicalHost(raw: string): boolean {
  const lower = raw.toLowerCase();
  return FORBIDDEN_PHYSICAL_HOST_TOKENS.some((tok) => lower.includes(tok));
}

export function buildGapClosureCanonicalPayloadForCid(
  receipt: Lineageos24GapClosurePayload | Lineageos24GapClosureReceiptOutput,
): Lineageos24GapClosurePayload {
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
    crossVerification: receipt.crossVerification,
    closedSurfaceIds: receipt.closedSurfaceIds,
    remainingPreHardwareGapSurfaceIds: receipt.remainingPreHardwareGapSurfaceIds,
    preservedPhysicalOnlySurfaceIds: receipt.preservedPhysicalOnlySurfaceIds,
    surfaceResults: receipt.surfaceResults,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function runLineageos24GapSurfaceVerification(
  options: RunGapVerifierOptions = {},
): Lineageos24GapClosureReceiptOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode: "dry-run" | "seal" = options.dryRun ? "dry-run" : "seal";

  if (
    (options.requestedPhysicalScorePct ?? 0) !== 0 ||
    (options.strictHardwareVerifiedOverride ?? false) !== false ||
    (options.requiresOwnerPhysicalGateOverride ?? true) !== true
  ) {
    throw new Lineageos24GapVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "KOTOBA-296: pre-hardware LineageOS 24 gap verifiers must keep physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
    );
  }
  if ((options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES) !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new Lineageos24GapVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Refused logicalSectorBytes=${String(options.logicalSectorBytesOverride)}; 512e required, 4Kn refused fail-closed.`,
    );
  }
  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new Lineageos24GapVerifierError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Retired Linux VM premise '${vmKind}' forbidden (ADR-0011); only awai-vm-android permitted.`,
    );
  }

  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");

  const manifest = build7735hsP5Manifest({ repoRoot });

  // Execute all 11 real byte-level / structural / cryptographic gap verifiers
  const surfaceResults: SurfaceGapVerificationResult[] = [
    verifySurfaceL04RamLiveInitramfsBoot(),
    verifySurfaceL23DmVeritySuperAndVintf(),
    verifySurfaceL24UserdataFscryptKeymintWnfs(),
    verifySurfaceL63ArtKotobaIsolation(),
    verifySurfaceL71SurfaceFlingerHwc(),
    verifySurfaceL73ClipboardA11yAudioMedia(),
    verifySurfaceL81AmsWmsInitRc(),
    verifySurfaceL83LineageTrustNetdEbpf(),
    verifySurfaceL84ApexSeedvaultOta(),
    verifySurfaceL92ItonamiStoreSignedCid(),
    verifySurfaceL93ManimaniBotsWorkspace(),
  ];

  // Fail closed if any surface verifier failed or attempted to touch physical-only surfaces
  const canonicalIds = new Set(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.map((s) => s.id));
  const physicalOnlySet = new Set<string>(PHYSICAL_ONLY_SURFACE_IDS);
  for (const sr of surfaceResults) {
    if (!canonicalIds.has(sr.surfaceId)) {
      throw new Lineageos24GapVerifierError(
        "ERR_UNKNOWN_SURFACE_ID",
        `Surface '${sr.surfaceId}' is not a canonical 36-surface LineageOS 24 ID.`,
      );
    }
    if (physicalOnlySet.has(sr.surfaceId)) {
      throw new Lineageos24GapVerifierError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `KOTOBA-296: physical-only surface '${sr.surfaceId}' cannot be closed by pre-hardware protocol verifiers.`,
      );
    }
    if (!sr.passed || sr.positiveCount === 0 || sr.negativeCount === 0) {
      throw new Lineageos24GapVerifierError(
        "ERR_GAP_VERIFIER_FAILED",
        `Gap surface verifier '${sr.surfaceId}' failed (${sr.passedCount}/${sr.totalCount}).`,
      );
    }
  }

  const totalPositiveChecks = surfaceResults.reduce((acc, s) => acc + s.positiveCount, 0);
  const totalNegativeChecks = surfaceResults.reduce((acc, s) => acc + s.negativeCount, 0);
  const totalChecksPassed = surfaceResults.reduce((acc, s) => acc + s.passedCount, 0);
  const totalChecks = surfaceResults.reduce((acc, s) => acc + s.totalCount, 0);

  const payload: Lineageos24GapClosurePayload = {
    schema: GAP_CLOSURE_RECEIPT_SCHEMA,
    cidType: GAP_CLOSURE_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "protocol-verifier",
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
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    adrRefs: ["ADR-0026-D18", "ADR-0011", "ADR-2608130100", "ADR-0093"],
    crossVerification: {
      manifestCid: manifest.manifestCid,
      profileSha256: bundle.profileSha256,
      hardwareSha256: bundle.hardwareSha256,
    },
    closedSurfaceIds: [...CLOSED_LINEAGE24_GAP_SURFACE_IDS],
    remainingPreHardwareGapSurfaceIds: [...REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS],
    preservedPhysicalOnlySurfaceIds: [...PHYSICAL_ONLY_SURFACE_IDS],
    surfaceResults,
    summary: {
      allClosedSurfacesPassed: true,
      closedGapSurfaceCount: surfaceResults.length,
      remainingPreHardwareGapCount: REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS.length,
      preservedPhysicalOnlyCount: PHYSICAL_ONLY_SURFACE_IDS.length,
      totalPositiveChecks,
      totalNegativeChecks,
      totalChecksPassed,
      totalChecks,
      zeroPrivateKeyMaterialConfirmed: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note: "Deterministic byte-level, structural, and cryptographic LineageOS 24 gap-surface verifiers closing 11/14 pre-hardware engineering gaps (preserving 3 interactive GUI/browser gaps and all 5 physical-7735HS-only surfaces untouched). Strictly pre-hardware: physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296).",
  };

  const { cid, sha256Hex: dagCborSha256, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const output: Lineageos24GapClosureReceiptOutput = {
    receiptCid: cid,
    receiptCidType: GAP_CLOSURE_RECEIPT_CID_TYPE,
    dagCborSha256,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertNoSecretMaterialInReceipt(output);
  return output;
}

export function verifyLineageos24GapClosureReceipt(
  receipt: Lineageos24GapClosureReceiptOutput,
  options: { repoRoot?: string } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  closedGapSurfaceCount: number;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== GAP_CLOSURE_RECEIPT_SCHEMA) {
    throw new Lineageos24GapVerifierError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${GAP_CLOSURE_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  try {
    assertNoSecretMaterialInReceipt(receipt);
  } catch (err) {
    throw new Lineageos24GapVerifierError(
      "ERR_RECEIPT_SECRET_LEAK",
      err instanceof Error ? err.message : String(err),
    );
  }

  if (
    receipt.evidenceLevel !== "protocol-verifier" ||
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.summary?.physicalScorePct !== 0 ||
    receipt.summary?.strictHardwareVerified !== false ||
    receipt.summary?.requiresOwnerPhysicalGate !== true
  ) {
    throw new Lineageos24GapVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "KOTOBA-296: gap-closure receipt must keep evidenceLevel='protocol-verifier', physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
    );
  }

  if (
    receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES ||
    receipt.physicalSectorBytes !== EXPECTED_PHYSICAL_SECTOR_BYTES ||
    receipt.reject4Kn !== true
  ) {
    throw new Lineageos24GapVerifierError("ERR_SECTOR_SIZE_NOT_512E", "Receipt must enforce 512e logical sectors.");
  }

  if (
    receipt.vmKind !== "awai-vm-android" ||
    receipt.noLinuxVmPremise !== true ||
    isRetiredLinuxVmValue(receipt.vmKind)
  ) {
    throw new Lineageos24GapVerifierError("ERR_RETIRED_LINUX_VM_PREMISE", "Receipt violates ADR-0011 Android-VM-only rule.");
  }

  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new Lineageos24GapVerifierError("ERR_OTEHON_RUNTIME_FALLBACK", "Receipt violates Otehon non-fallback invariant.");
  }

  // Recompute DAG-CBOR CIDv1
  const canonical = buildGapClosureCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new Lineageos24GapVerifierError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Gap-closure receipt CID mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  // Verify repo bindings
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const manifest = build7735hsP5Manifest({ repoRoot });
  if (
    receipt.crossVerification?.manifestCid !== manifest.manifestCid ||
    receipt.crossVerification?.profileSha256 !== bundle.profileSha256 ||
    receipt.crossVerification?.hardwareSha256 !== bundle.hardwareSha256
  ) {
    throw new Lineageos24GapVerifierError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Gap-closure receipt crossVerification bindings do not match canonical repo manifest/profile/hardware.",
    );
  }

  // Verify all closed surfaces passed and zero physical-only surfaces were touched
  const physicalOnlySet = new Set<string>(PHYSICAL_ONLY_SURFACE_IDS);
  if (
    !Array.isArray(receipt.surfaceResults) ||
    receipt.surfaceResults.length !== CLOSED_LINEAGE24_GAP_SURFACE_IDS.length
  ) {
    throw new Lineageos24GapVerifierError("ERR_GAP_VERIFIER_INCOMPLETE", "Surface results count mismatch.");
  }
  for (const sr of receipt.surfaceResults) {
    if (physicalOnlySet.has(sr.surfaceId)) {
      throw new Lineageos24GapVerifierError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Physical-only surface '${sr.surfaceId}' must never appear in closed gap surfaceResults.`,
      );
    }
    if (
      !sr.passed ||
      sr.positiveCount <= 0 ||
      sr.negativeCount <= 0 ||
      sr.passedCount !== sr.totalCount ||
      sr.physicalScorePct !== 0 ||
      sr.strictHardwareVerified !== false ||
      sr.requiresOwnerPhysicalGate !== true
    ) {
      throw new Lineageos24GapVerifierError(
        "ERR_GAP_VERIFIER_FAILED",
        `Surface '${sr.surfaceId}' failed verification or KOTOBA-296 check.`,
      );
    }
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    closedGapSurfaceCount: receipt.surfaceResults.length,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

export function parseGapVerifierCliArgs(argv: string[]): ParsedGapVerifierCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new Lineageos24GapVerifierError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host: ${token}.`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new Lineageos24GapVerifierError("ERR_RETIRED_LINUX_VM_PREMISE", "Retired Linux VM premise forbidden (ADR-0011).");
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val)) {
        throw new Lineageos24GapVerifierError("ERR_RETIRED_LINUX_VM_PREMISE", `Rejected --vm-kind=${val}.`);
      }
      if (val !== "awai-vm-android") {
        throw new Lineageos24GapVerifierError("ERR_UNKNOWN_FLAG", `Unsupported --vm-kind=${val}.`);
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new Lineageos24GapVerifierError("ERR_SECTOR_SIZE_NOT_512E", "4Kn sector geometry refused fail-closed.");
    }
    if (
      token === "--logical-sector-bytes" ||
      token.startsWith("--logical-sector-bytes=") ||
      token === "--sector-size" ||
      token.startsWith("--sector-size=")
    ) {
      const raw = token.includes("=") ? token.slice(token.indexOf("=") + 1) : (argv[i + 1] ?? "");
      if (Number(raw) !== EXPECTED_LOGICAL_SECTOR_BYTES) {
        throw new Lineageos24GapVerifierError("ERR_SECTOR_SIZE_NOT_512E", `Rejected logical sector size '${raw}'.`);
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new Lineageos24GapVerifierError("ERR_OTEHON_RUNTIME_FALLBACK", "Otehon runtime fallback forbidden.");
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=")
    ) {
      throw new Lineageos24GapVerifierError("ERR_PHYSICAL_GATE_VIOLATION", "KOTOBA-296 physical gate bypass forbidden.");
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=") ? token.slice("--physical-score-pct=".length) : (argv[i + 1] ?? "");
      if (!Number.isFinite(Number(raw)) || Number(raw) !== 0) {
        throw new Lineageos24GapVerifierError("ERR_PHYSICAL_GATE_VIOLATION", `Refused --physical-score-pct=${raw}.`);
      }
    }
    if (token === "--allow-egress" || token.startsWith("--allow-egress=")) {
      throw new Lineageos24GapVerifierError("ERR_GREEN_CROSS_EGRESS_FORBIDDEN", "Green-Cross requires egress='off'.");
    }
    if (token === "--export-private-key" || token.startsWith("--export-private-key=")) {
      throw new Lineageos24GapVerifierError("ERR_ADR0093_KEY_EXPORT_FORBIDDEN", "ADR-0093 forbids exporting private keys.");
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
        "vm-kind": { type: "string" },
        "logical-sector-bytes": { type: "string" },
        "sector-size": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    throw new Lineageos24GapVerifierError(
      "ERR_UNKNOWN_FLAG",
      `Fail-closed CLI parse error: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  return {
    dryRun: Boolean(parsed.values["dry-run"]),
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
  };
}

export function runGapVerifierCli(
  argv: string[],
  options: Omit<RunGapVerifierOptions, "dryRun"> = {},
):
  | Lineageos24GapClosureReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      closedGapSurfaceCount: number;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    } {
  const cli = parseGapVerifierCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    try {
      assertNoSecretMaterialInReceipt(raw);
    } catch (err) {
      throw new Lineageos24GapVerifierError(
        "ERR_RECEIPT_SECRET_LEAK",
        err instanceof Error ? err.message : String(err),
      );
    }
    const parsed = JSON.parse(raw) as Lineageos24GapClosureReceiptOutput;
    return verifyLineageos24GapClosureReceipt(parsed, { repoRoot });
  }

  const output = runLineageos24GapSurfaceVerification({
    ...options,
    repoRoot,
    dryRun: cli.dryRun,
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
    const result = runGapVerifierCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof Lineageos24GapVerifierError) {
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
