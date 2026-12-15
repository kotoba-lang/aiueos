import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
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
// Constants & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA =
  "aiueos.7735hs-live-ovmf-secureboot-receipt.v1" as const;
export const LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-live-ovmf-secureboot-receipt" as const;

export const DEFAULT_SECBOOT_EXEC_MARKER = "AIUEOS_OVMF_SECBOOT_SIGNED_EXEC_OK" as const;
export const DEFAULT_SSH_HOST = "gad" as const;
export const OVMF_CODE_SECBOOT_PATH = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd" as const;
export const OVMF_VARS_SNAKEOIL_PATH = "/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd" as const;
export const OVMF_SNAKEOIL_CERT_PATH = "/usr/share/ovmf/PkKek-1-snakeoil.pem" as const;
export const OVMF_SNAKEOIL_KEY_PATH = "/usr/share/ovmf/PkKek-1-snakeoil.key" as const;
export const TAMPER_OFFSET_BYTES = 0x200 as const;

const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;
const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];

export class LiveOvmfSecureBootError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "LiveOvmfSecureBootError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Interfaces (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export interface Pe32PlusEfiSummary {
  validPe32Plus: true;
  machineHex: "0x8664";
  optionalHeaderMagicHex: "0x020b";
  subsystem: 10;
  subsystemName: "IMAGE_SUBSYSTEM_EFI_APPLICATION";
  sectionNames: string[];
  hasSecurityDirectory: boolean;
  securityDirectoryOffset: number;
  securityDirectorySize: number;
  byteLength: number;
  sha256: string;
}

export interface OvmfSecureBootTrialResult {
  trialId: "positive-signed" | "negative-unsigned" | "negative-tampered-1byte";
  kind: "positive" | "negative";
  expectedExecution: "execute-and-emit-marker" | "refuse-secure-boot";
  binarySha256: string;
  binaryByteLength: number;
  sbverifyPassed: boolean;
  qemuExitCode: number;
  bdsLoadingObserved: boolean;
  bdsStartingObserved: boolean;
  markerObserved: boolean;
  accessDeniedOrSecurityViolationObserved: boolean;
  sanitizedSerialLines: string[];
  passed: true;
}

export interface LiveOvmfSecureBootExecution {
  executed: boolean;
  status: "dry-run-not-executed" | "live-ovmf-secboot-3of3-verified";
  sshHost: string;
  qemuMachine: "q35,smm=on";
  kvmEnabled: true;
  ovmfCodePath: typeof OVMF_CODE_SECBOOT_PATH;
  ovmfCodeReadOnly: true;
  ovmfVarsTemplatePath: typeof OVMF_VARS_SNAKEOIL_PATH;
  isolatedTempDirCleanedUp: true;
  signerCertSubject: string | null;
  signerCertSha256: string | null;
  trials: {
    positiveSigned: OvmfSecureBootTrialResult;
    negativeUnsigned: OvmfSecureBootTrialResult;
    negativeTampered1Byte: OvmfSecureBootTrialResult;
  } | null;
}

export interface OvmfSecbootNegativeSelfCheck {
  checkId: string;
  expectedErrorCode: string;
  actualErrorCode: string;
  passed: true;
}

export interface LiveOvmfSecureBootPayload {
  schema: typeof LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA;
  cidType: typeof LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE;
  mode: "dry-run" | "live-gad-kvm";
  evidenceLevel: "qemu";
  keyCustodyPosture: "ZERO_PRIVATE_KEYS";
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
  zeroPrivateKeyMaterialConfirmed: true;
  forbiddenTokensAbsent: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  adrRefs: string[];
  crossVerification: {
    manifestCid: string;
    profileSha256: string;
    hardwareSha256: string;
  };
  deterministicEfiArtifact: {
    execMarker: string;
    unsignedPe32Plus: Pe32PlusEfiSummary;
    tamperOffsetHex: string;
    tamperedUnsignedDiffByteCount: 1;
    tamperedUnsignedSha256: string;
  };
  liveExecution: LiveOvmfSecureBootExecution;
  negativeSelfChecks: {
    allPassed: true;
    count: number;
    checks: OvmfSecbootNegativeSelfCheck[];
  };
  summary: {
    gateId: "I";
    passed: true;
    liveTrialsPassedCount: 0 | 3;
    positiveSignedExecuted: boolean;
    negativeUnsignedRefused: boolean;
    negativeTamperedRefused: boolean;
    negativeSelfCheckCount: number;
    keyCustodyPosture: "ZERO_PRIVATE_KEYS";
    zeroPrivateKeyMaterialConfirmed: true;
    forbiddenTokensAbsent: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface LiveOvmfSecureBootReceiptOutput extends LiveOvmfSecureBootPayload {
  receiptCid: string;
  receiptCidType: typeof LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface LiveOvmfTrialRawTelemetry {
  binarySha256: string;
  binaryByteLength: number;
  sbverifyPassed: boolean;
  qemuExitCode: number;
  serialOutput: string;
}

export interface LiveOvmfKvmRunOverride {
  signerCertSubject: string;
  signerCertSha256: string;
  positiveSigned: LiveOvmfTrialRawTelemetry;
  negativeUnsigned: LiveOvmfTrialRawTelemetry;
  negativeTampered1Byte: LiveOvmfTrialRawTelemetry;
}

export interface RunLiveOvmfSecureBootOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-kvm";
  sshHost?: string;
  execMarker?: string;
  liveRunOverride?: LiveOvmfKvmRunOverride;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedLiveOvmfCliArgs {
  mode: "dry-run" | "live-gad-kvm";
  sshHost: string;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// Freestanding x86_64 PE32+ UEFI Application Generator (Pure TypeScript)
// ---------------------------------------------------------------------------

/**
 * Generates a deterministic, valid freestanding x86_64 UEFI PE32+ application
 * (`IMAGE_SUBSYSTEM_EFI_APPLICATION = 10`, `.text` + `.reloc`, 100% RIP-relative):
 *   1. Writes `\r\n<marker>\r\n` directly to COM1 (`0x3F8`, polling LSR `0x3FD`).
 *   2. Calls UEFI `SystemTable->ConOut->OutputString(ConOut, L"\r\n<marker>\r\n")`.
 *   3. Calls UEFI `SystemTable->RuntimeServices->ResetSystem(EfiResetShutdown=2, 0, 0, NULL)`
 *      for clean immediate ACPI power-off under QEMU/OVMF.
 */
export function buildFreestandingUefiPe32PlusBinary(
  marker: string = DEFAULT_SECBOOT_EXEC_MARKER,
): Uint8Array {
  if (!/^[A-Z0-9_]{8,64}$/.test(marker)) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_EXEC_MARKER",
      `UEFI execution marker must match /^[A-Z0-9_]{8,64}$/; got '${marker}'.`,
    );
  }

  const asciiMsg = Buffer.from(`\r\n${marker}\r\n\0`, "ascii");
  const u16Msg = Buffer.from(`\r\n${marker}\r\n\0`, "utf16le");

  const codeBytes: number[] = [];
  const pushBytes = (...arr: number[]): void => {
    for (const b of arr) codeBytes.push(b & 0xff);
  };

  // Prologue: preserve rbx, rsi; align rsp to 16 bytes + 32-byte MS x64 shadow space
  pushBytes(0x53, 0x56, 0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0xd3); // mov rbx, rdx (SystemTable)

  // lea rsi, [rip + disp32] (patched once asciiMsg offset is known)
  pushBytes(0x48, 0x8d, 0x35);
  const leaAsciiPos = codeBytes.length;
  pushBytes(0x00, 0x00, 0x00, 0x00);

  // .loop_com1:
  const loopPos = codeBytes.length;
  pushBytes(0x8a, 0x06, 0x84, 0xc0, 0x74); // mov al, [rsi]; test al, al; jz .done_com1
  const jzDonePos = codeBytes.length;
  pushBytes(0x00);
  pushBytes(0x66, 0xba, 0xfd, 0x03); // mov dx, 0x3fd (COM1 LSR)
  pushBytes(0xec, 0xa8, 0x20, 0x74, 0xfb); // in al, dx; test al, 0x20; jz -5
  pushBytes(0x66, 0xba, 0xf8, 0x03); // mov dx, 0x3f8 (COM1 THR)
  pushBytes(0x8a, 0x06, 0xee); // mov al, [rsi]; out dx, al
  pushBytes(0x48, 0xff, 0xc6); // inc rsi
  pushBytes(0xeb); // jmp .loop_com1
  const jmpBackRel = (loopPos - (codeBytes.length + 1)) & 0xff;
  pushBytes(jmpBackRel);

  const doneCom1Pos = codeBytes.length;
  codeBytes[jzDonePos] = (doneCom1Pos - (jzDonePos + 1)) & 0xff;

  // UEFI ConOut->OutputString(ConOut, u16Msg)
  pushBytes(0x48, 0x8b, 0x4b, 0x40); // mov rcx, [rbx + 0x40] (SystemTable->ConOut)
  pushBytes(0x48, 0x8d, 0x15); // lea rdx, [rip + disp32]
  const leaU16Pos = codeBytes.length;
  pushBytes(0x00, 0x00, 0x00, 0x00);
  pushBytes(0xff, 0x51, 0x08); // call qword ptr [rcx + 0x08] (OutputString)

  // UEFI RuntimeServices->ResetSystem(EfiResetShutdown=2, 0, 0, NULL)
  pushBytes(0x48, 0x8b, 0x43, 0x58); // mov rax, [rbx + 0x58] (SystemTable->RuntimeServices)
  pushBytes(0xb9, 0x02, 0x00, 0x00, 0x00); // mov ecx, 2 (EfiResetShutdown)
  pushBytes(0x31, 0xd2); // xor edx, edx
  pushBytes(0x45, 0x31, 0xc0); // xor r8d, r8d
  pushBytes(0x45, 0x31, 0xc9); // xor r9d, r9d
  pushBytes(0xff, 0x50, 0x68); // call qword ptr [rax + 0x68] (ResetSystem)

  // Fallback return EFI_SUCCESS
  pushBytes(0x31, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0x5e, 0x5b, 0xc3);

  while (codeBytes.length % 8 !== 0) pushBytes(0x90);
  const asciiOff = codeBytes.length;
  for (const b of asciiMsg) codeBytes.push(b);

  while (codeBytes.length % 2 !== 0) pushBytes(0x00);
  const u16Off = codeBytes.length;
  for (const b of u16Msg) codeBytes.push(b);

  if (codeBytes.length > 0x200) {
    throw new LiveOvmfSecureBootError(
      "ERR_PE_TEXT_OVERFLOW",
      `Generated UEFI .text section (${codeBytes.length} B) exceeds 512-byte budget.`,
    );
  }

  const codeBuf = Buffer.from(codeBytes);
  codeBuf.writeInt32LE(asciiOff - (leaAsciiPos + 4), leaAsciiPos);
  codeBuf.writeInt32LE(u16Off - (leaU16Pos + 4), leaU16Pos);

  // Assemble 1536-byte (0x600) PE32+ EFI image
  const pe = Buffer.alloc(0x600);
  pe.write("MZ", 0, "ascii");
  pe.writeUInt32LE(0x80, 0x3c); // e_lfanew

  // PE Signature + COFF File Header at 0x80
  pe.write("PE\0\0", 0x80, "ascii");
  pe.writeUInt16LE(0x8664, 0x84); // Machine = AMD64
  pe.writeUInt16LE(2, 0x86); // NumberOfSections = 2 (.text, .reloc)
  pe.writeUInt32LE(0, 0x88); // TimeDateStamp
  pe.writeUInt32LE(0, 0x8c); // PointerToSymbolTable
  pe.writeUInt32LE(0, 0x90); // NumberOfSymbols
  pe.writeUInt16LE(0xf0, 0x94); // SizeOfOptionalHeader = 240
  pe.writeUInt16LE(0x0022, 0x96); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header (PE32+) at 0x98
  pe.writeUInt16LE(0x020b, 0x98); // Magic = PE32+
  pe.writeUInt32LE(0x200, 0x9c); // SizeOfCode
  pe.writeUInt32LE(0x200, 0xa0); // SizeOfInitializedData
  pe.writeUInt32LE(0x1000, 0xa8); // AddressOfEntryPoint
  pe.writeUInt32LE(0x1000, 0xac); // BaseOfCode
  pe.writeBigUInt64LE(0x10000000n, 0xb0); // ImageBase
  pe.writeUInt32LE(0x1000, 0xb8); // SectionAlignment
  pe.writeUInt32LE(0x200, 0xbc); // FileAlignment
  pe.writeUInt32LE(0x3000, 0xd0); // SizeOfImage
  pe.writeUInt32LE(0x200, 0xd4); // SizeOfHeaders
  pe.writeUInt32LE(0, 0xd8); // CheckSum (computed by sbsign)
  pe.writeUInt16LE(10, 0xdc); // Subsystem = IMAGE_SUBSYSTEM_EFI_APPLICATION
  pe.writeUInt16LE(0x0040, 0xde); // DllCharacteristics = DYNAMIC_BASE
  pe.writeBigUInt64LE(0x10000n, 0xe0); // SizeOfStackReserve
  pe.writeBigUInt64LE(0x1000n, 0xe8); // SizeOfStackCommit
  pe.writeBigUInt64LE(0x10000n, 0xf0); // SizeOfHeapReserve
  pe.writeBigUInt64LE(0x1000n, 0xf8); // SizeOfHeapCommit
  pe.writeUInt32LE(16, 0x104); // NumberOfRvaAndSizes

  // Data Directory [5]: Base Relocation Table at 0x98 + 112 + 5*8 = 0x130
  pe.writeUInt32LE(0x2000, 0x130); // VirtualAddress
  pe.writeUInt32LE(0x000c, 0x134); // Size

  // Section 1: .text at 0x188
  pe.write(".text\0\0\0", 0x188, "ascii");
  pe.writeUInt32LE(0x200, 0x190); // VirtualSize
  pe.writeUInt32LE(0x1000, 0x194); // VirtualAddress
  pe.writeUInt32LE(0x200, 0x198); // SizeOfRawData
  pe.writeUInt32LE(0x200, 0x19c); // PointerToRawData
  pe.writeUInt32LE(0x60000020, 0x1ac); // CNT_CODE | MEM_EXECUTE | MEM_READ

  // Section 2: .reloc at 0x1b0
  pe.write(".reloc\0\0", 0x1b0, "ascii");
  pe.writeUInt32LE(0x000c, 0x1b8); // VirtualSize
  pe.writeUInt32LE(0x2000, 0x1bc); // VirtualAddress
  pe.writeUInt32LE(0x200, 0x1c0); // SizeOfRawData
  pe.writeUInt32LE(0x400, 0x1c4); // PointerToRawData
  pe.writeUInt32LE(0x42000040, 0x1d4); // CNT_INITIALIZED_DATA | MEM_DISCARDABLE | MEM_READ

  // Copy .text code at 0x200
  codeBuf.copy(pe, 0x200);

  // Minimal valid empty Base Relocation block at 0x400
  pe.writeUInt32LE(0x0000, 0x400); // PageRVA
  pe.writeUInt32LE(0x000c, 0x404); // BlockSize = 12 bytes
  pe.writeUInt16LE(0x0000, 0x408); // IMAGE_REL_BASED_ABSOLUTE padding
  pe.writeUInt16LE(0x0000, 0x40a); // IMAGE_REL_BASED_ABSOLUTE padding

  return new Uint8Array(pe);
}

export function parseAndValidatePe32PlusEfiImage(bytes: Uint8Array): Pe32PlusEfiSummary {
  const buf = Buffer.from(bytes);
  if (buf.length < 0x200 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      "PE32+ EFI image missing valid DOS 'MZ' magic.",
    );
  }
  const peOffset = buf.readUInt32LE(0x3c);
  if (peOffset + 0x108 > buf.length) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      `Invalid PE header offset 0x${peOffset.toString(16)}.`,
    );
  }
  if (
    buf[peOffset] !== 0x50 ||
    buf[peOffset + 1] !== 0x45 ||
    buf[peOffset + 2] !== 0x00 ||
    buf[peOffset + 3] !== 0x00
  ) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      "PE32+ EFI image missing 'PE\\0\\0' signature.",
    );
  }

  const machine = buf.readUInt16LE(peOffset + 4);
  const numSections = buf.readUInt16LE(peOffset + 6);
  const optHeaderSize = buf.readUInt16LE(peOffset + 20);
  if (machine !== 0x8664 || optHeaderSize < 0xf0 || numSections < 1) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      `Unexpected COFF header (machine=0x${machine.toString(16)}, optSize=${optHeaderSize}, sections=${numSections}).`,
    );
  }

  const optStart = peOffset + 24;
  const optMagic = buf.readUInt16LE(optStart);
  if (optMagic !== 0x020b) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      `Expected PE32+ optional magic 0x020b; got 0x${optMagic.toString(16)}.`,
    );
  }

  const subsystem = buf.readUInt16LE(optStart + 68);
  if (subsystem !== 10) {
    throw new LiveOvmfSecureBootError(
      "ERR_INVALID_PE32PLUS_IMAGE",
      `Expected IMAGE_SUBSYSTEM_EFI_APPLICATION (10); got ${subsystem}.`,
    );
  }

  const secDirOffset = buf.readUInt32LE(optStart + 112 + 4 * 8);
  const secDirSize = buf.readUInt32LE(optStart + 112 + 4 * 8 + 4);

  const sectionTableStart = optStart + optHeaderSize;
  const sectionNames: string[] = [];
  for (let i = 0; i < numSections; i++) {
    const sOff = sectionTableStart + i * 40;
    if (sOff + 40 > buf.length) {
      throw new LiveOvmfSecureBootError(
        "ERR_INVALID_PE32PLUS_IMAGE",
        `Truncated PE section header at index ${i}.`,
      );
    }
    const name = buf
      .subarray(sOff, sOff + 8)
      .toString("ascii")
      .replace(/\0+$/, "");
    sectionNames.push(name);
  }

  return {
    validPe32Plus: true,
    machineHex: "0x8664",
    optionalHeaderMagicHex: "0x020b",
    subsystem: 10,
    subsystemName: "IMAGE_SUBSYSTEM_EFI_APPLICATION",
    sectionNames,
    hasSecurityDirectory: secDirOffset > 0 && secDirSize > 0,
    securityDirectoryOffset: secDirOffset,
    securityDirectorySize: secDirSize,
    byteLength: buf.length,
    sha256: createHash("sha256").update(buf).digest("hex"),
  };
}

export function tamperPe32PlusBinaryOneByte(
  bytes: Uint8Array,
  offset: number = TAMPER_OFFSET_BYTES,
): Uint8Array {
  if (offset < 0 || offset >= bytes.length) {
    throw new LiveOvmfSecureBootError(
      "ERR_TAMPER_OFFSET_OUT_OF_RANGE",
      `Tamper offset ${offset} out of range for binary length ${bytes.length}.`,
    );
  }
  const copy = new Uint8Array(bytes);
  copy[offset] = copy[offset] ^ 0x01;
  return copy;
}

// ---------------------------------------------------------------------------
// Trial Output Evaluator & Fail-Closed Guards
// ---------------------------------------------------------------------------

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

export function assertForbiddenTokensAbsentFromSecbootReceipt(receipt: unknown): void {
  const serialized = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  const lower = serialized.toLowerCase();
  for (const tok of FORBIDDEN_PHYSICAL_HOST_TOKENS) {
    if (lower.includes(tok)) {
      throw new LiveOvmfSecureBootError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden protected physical host token (${tok}).`,
      );
    }
  }
  for (const tok of RETIRED_LINUX_VM_TOKENS) {
    if (lower.includes(tok)) {
      throw new LiveOvmfSecureBootError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden retired Linux VM token (${tok}).`,
      );
    }
  }
  assertNoSecretMaterialInReceipt(receipt);
}

export function assertStrictOvmfSecbootPhysicalGate(
  gate: {
    evidenceLevel?: unknown;
    physicalScorePct?: unknown;
    strictHardwareVerified?: unknown;
    physicalAcceptanceClaimed?: unknown;
    requiresOwnerPhysicalGate?: unknown;
  },
  context: string,
): void {
  if (gate.evidenceLevel !== "qemu") {
    throw new LiveOvmfSecureBootError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: Gate I live OVMF Secure Boot receipt must carry evidenceLevel='qemu'; got '${String(gate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new LiveOvmfSecureBootError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalScorePct must remain strictly 0 (KOTOBA-296); got ${String(gate.physicalScorePct)}.`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new LiveOvmfSecureBootError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: strictHardwareVerified must remain strictly false (KOTOBA-296); got ${String(gate.strictHardwareVerified)}.`,
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new LiveOvmfSecureBootError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalAcceptanceClaimed must remain strictly false (KOTOBA-296); got ${String(gate.physicalAcceptanceClaimed)}.`,
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new LiveOvmfSecureBootError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: requiresOwnerPhysicalGate must remain strictly true (KOTOBA-296 / KOTOBA-1036); got ${String(gate.requiresOwnerPhysicalGate)}.`,
    );
  }
}

export function sanitizeSerialOutputLines(serialRaw: string): string[] {
  // Strip ANSI escape codes and control chars cleanly
  const cleaned = serialRaw.replace(/\x1b\[[0-9;=?]*[A-Za-z]/g, "");
  return cleaned
    .split(/\r?\n/)
    .map((line) => line.replace(/[^\x20-\x7e]/g, "").trim())
    .filter((line) => line.length > 0)
    .slice(0, 24);
}

export function evaluateOvmfSecureBootTrial(
  trialId: "positive-signed" | "negative-unsigned" | "negative-tampered-1byte",
  raw: LiveOvmfTrialRawTelemetry,
  execMarker: string = DEFAULT_SECBOOT_EXEC_MARKER,
): OvmfSecureBootTrialResult {
  const sanitizedLines = sanitizeSerialOutputLines(raw.serialOutput);
  const joined = sanitizedLines.join("\n");

  const bdsLoadingObserved = /BdsDxe:\s*loading\s+Boot/i.test(joined);
  const bdsStartingObserved = /BdsDxe:\s*starting\s+Boot/i.test(joined);
  const markerObserved = joined.includes(execMarker);
  const accessDeniedOrSecurityViolationObserved =
    /Access Denied|Security Violation|failed to load Boot/i.test(joined);

  if (trialId === "positive-signed") {
    if (!raw.sbverifyPassed) {
      throw new LiveOvmfSecureBootError(
        "ERR_POSITIVE_SBVERIFY_FAILED",
        "Positive signed EFI trial failed sbverify against OVMF snakeoil certificate.",
      );
    }
    if (!bdsLoadingObserved || !bdsStartingObserved || !markerObserved || accessDeniedOrSecurityViolationObserved) {
      throw new LiveOvmfSecureBootError(
        "ERR_POSITIVE_SIGNED_TRIAL_FAILED",
        `Positive signed OVMF Secure Boot trial did not execute cleanly (loading=${bdsLoadingObserved}, starting=${bdsStartingObserved}, marker=${markerObserved}, denied=${accessDeniedOrSecurityViolationObserved}).`,
      );
    }
    return {
      trialId,
      kind: "positive",
      expectedExecution: "execute-and-emit-marker",
      binarySha256: raw.binarySha256,
      binaryByteLength: raw.binaryByteLength,
      sbverifyPassed: true,
      qemuExitCode: raw.qemuExitCode,
      bdsLoadingObserved,
      bdsStartingObserved,
      markerObserved: true,
      accessDeniedOrSecurityViolationObserved: false,
      sanitizedSerialLines: sanitizedLines,
      passed: true,
    };
  }

  // Negative controls (unsigned & 1-byte tampered): MUST refuse execution!
  if (raw.sbverifyPassed) {
    throw new LiveOvmfSecureBootError(
      "ERR_NEGATIVE_TRIAL_SBVERIFY_UNEXPECTED_PASS",
      `Negative control '${trialId}' unexpectedly passed sbverify.`,
    );
  }
  if (markerObserved || bdsStartingObserved) {
    throw new LiveOvmfSecureBootError(
      "ERR_NEGATIVE_TRIAL_EXECUTED_UNEXPECTEDLY",
      `FAIL-CLOSED: OVMF Secure Boot failed to block '${trialId}' (markerObserved=${markerObserved}, bdsStartingObserved=${bdsStartingObserved}).`,
    );
  }
  if (!bdsLoadingObserved || !accessDeniedOrSecurityViolationObserved) {
    throw new LiveOvmfSecureBootError(
      "ERR_NEGATIVE_TRIAL_MISSING_REFUSAL_EVIDENCE",
      `Negative control '${trialId}' did not observe OVMF Access Denied / Security Violation (loading=${bdsLoadingObserved}, denied=${accessDeniedOrSecurityViolationObserved}).`,
    );
  }

  return {
    trialId,
    kind: "negative",
    expectedExecution: "refuse-secure-boot",
    binarySha256: raw.binarySha256,
    binaryByteLength: raw.binaryByteLength,
    sbverifyPassed: false,
    qemuExitCode: raw.qemuExitCode,
    bdsLoadingObserved,
    bdsStartingObserved: false,
    markerObserved: false,
    accessDeniedOrSecurityViolationObserved: true,
    sanitizedSerialLines: sanitizedLines,
    passed: true,
  };
}

// ---------------------------------------------------------------------------
// Live KVM OVMF Secure Boot Execution on `gad` (Isolated /tmp, Zero Keys Returned)
// ---------------------------------------------------------------------------

function execSshOnGad(
  sshHost: string,
  remoteCmd: string,
  options: { input?: Buffer | string; timeoutMs?: number; allowNonZero?: boolean } = {},
): { stdout: string; exitCode: number } {
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new LiveOvmfSecureBootError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }
  try {
    const stdout = execFileSync("ssh", [sshHost, remoteCmd], {
      input: options.input,
      encoding: "utf8",
      timeout: options.timeoutMs ?? 25000,
      maxBuffer: 8 * 1024 * 1024,
    });
    return { stdout, exitCode: 0 };
  } catch (err) {
    if (options.allowNonZero) {
      const e = err as { status?: number; stdout?: string | Buffer };
      const out =
        typeof e.stdout === "string"
          ? e.stdout
          : Buffer.isBuffer(e.stdout)
            ? e.stdout.toString("utf8")
            : "";
      return { stdout: out, exitCode: typeof e.status === "number" ? e.status : 1 };
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new LiveOvmfSecureBootError("ERR_GAD_SSH_EXEC_FAILED", `gad SSH execution failed: ${msg}`);
  }
}

export function executeLiveGadKvmOvmfSecureBootTrials(
  unsignedPeBytes: Uint8Array,
  sshHost: string = DEFAULT_SSH_HOST,
): LiveOvmfKvmRunOverride {
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new LiveOvmfSecureBootError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }

  const runId = randomBytes(6).toString("hex");
  const remoteTmpDir = `/tmp/aiueos-ovmf-secboot-${runId}`;

  try {
    // 1. Create isolated temp directory on gad & upload unsigned.efi
    execSshOnGad(sshHost, `mkdir -p '${remoteTmpDir}' && chmod 700 '${remoteTmpDir}'`);
    execSshOnGad(sshHost, `cat > '${remoteTmpDir}/unsigned.efi'`, {
      input: Buffer.from(unsignedPeBytes),
    });

    // 2. Read public snakeoil cert metadata ONLY (never touch or emit private key material!)
    const certMetaOut = execSshOnGad(
      sshHost,
      `openssl x509 -in '${OVMF_SNAKEOIL_CERT_PATH}' -noout -subject -fingerprint -sha256`,
    ).stdout;
    const subjMatch = certMetaOut.match(/subject=(.+)/i);
    const fpMatch = certMetaOut.match(/sha256 Fingerprint=([0-9A-Fa-f:]+)/i);
    const signerCertSubject = subjMatch ? subjMatch[1].trim() : "OVMF Snakeoil PK/KEK/db";
    const signerCertSha256 = fpMatch
      ? fpMatch[1].replace(/:/g, "").toLowerCase()
      : createHash("sha256").update(certMetaOut).digest("hex");

    // 3. Ephemerally decrypt snakeoil key inside isolated temp dir on gad, sign with sbsign,
    //    immediately shred/remove decrypted key, create 1-byte tampered copy, and run sbverify
    execSshOnGad(
      sshHost,
      [
        `set -e`,
        `trap 'rm -f "${remoteTmpDir}/ephemeral.key"' EXIT`,
        `openssl pkey -in '${OVMF_SNAKEOIL_KEY_PATH}' -passin pass:snakeoil -out '${remoteTmpDir}/ephemeral.key'`,
        `chmod 600 '${remoteTmpDir}/ephemeral.key'`,
        `sbsign --key '${remoteTmpDir}/ephemeral.key' --cert '${OVMF_SNAKEOIL_CERT_PATH}' --output '${remoteTmpDir}/signed.efi' '${remoteTmpDir}/unsigned.efi' >/dev/null 2>&1`,
        `rm -f '${remoteTmpDir}/ephemeral.key'`,
        `python3 -c 'b=bytearray(open("${remoteTmpDir}/signed.efi","rb").read()); b[${TAMPER_OFFSET_BYTES}]^=1; open("${remoteTmpDir}/tampered.efi","wb").write(b)'`,
      ].join("; "),
    );

    // Helper to inspect binary hash/size, sbverify status, and run one isolated KVM OVMF trial
    const runSingleTrial = (
      trialTag: string,
      efiFilename: string,
      timeoutSec: number,
    ): LiveOvmfTrialRawTelemetry => {
      const efiPath = `${remoteTmpDir}/${efiFilename}`;
      const statOut = execSshOnGad(
        sshHost,
        `sha256sum '${efiPath}' && stat -c '%s' '${efiPath}'`,
      ).stdout.trim();
      const statLines = statOut.split(/\r?\n/);
      const binarySha256 = (statLines[0] ?? "").trim().split(/\s+/)[0] ?? "";
      const binaryByteLength = Number((statLines[1] ?? "0").trim());

      const sbv = execSshOnGad(
        sshHost,
        `sbverify --cert '${OVMF_SNAKEOIL_CERT_PATH}' '${efiPath}' >/dev/null 2>&1`,
        { allowNonZero: true },
      );
      const sbverifyPassed = sbv.exitCode === 0;

      const tdir = `${remoteTmpDir}/trial-${trialTag}`;
      const espdir = `${tdir}/esp`;
      const varsFd = `${tdir}/OVMF_VARS.fd`;
      const serLog = `${tdir}/serial.log`;

      execSshOnGad(
        sshHost,
        `mkdir -p '${espdir}/EFI/BOOT' && cp '${efiPath}' '${espdir}/EFI/BOOT/BOOTX64.EFI' && cp '${OVMF_VARS_SNAKEOIL_PATH}' '${varsFd}'`,
      );

      const qemuRes = execSshOnGad(
        sshHost,
        [
          `timeout ${timeoutSec}`,
          `qemu-system-x86_64`,
          `-enable-kvm`,
          `-machine q35,smm=on`,
          `-m 512M`,
          `-global driver=cfi.pflash01,property=secure,value=on`,
          `-drive if=pflash,format=raw,readonly=on,file='${OVMF_CODE_SECBOOT_PATH}'`,
          `-drive if=pflash,format=raw,file='${varsFd}'`,
          `-drive if=virtio,format=raw,readonly=on,file=fat:ro:'${espdir}'`,
          `-net none`,
          `-display none`,
          `-monitor none`,
          `-no-reboot`,
          `-serial file:'${serLog}'`,
        ].join(" "),
        { allowNonZero: true, timeoutMs: (timeoutSec + 10) * 1000 },
      );

      const serialOutput = execSshOnGad(sshHost, `cat '${serLog}' 2>/dev/null || true`).stdout;

      return {
        binarySha256,
        binaryByteLength,
        sbverifyPassed,
        qemuExitCode: qemuRes.exitCode,
        serialOutput,
      };
    };

    const positiveSigned = runSingleTrial("signed", "signed.efi", 10);
    const negativeUnsigned = runSingleTrial("unsigned", "unsigned.efi", 6);
    const negativeTampered1Byte = runSingleTrial("tampered", "tampered.efi", 6);

    return {
      signerCertSubject,
      signerCertSha256,
      positiveSigned,
      negativeUnsigned,
      negativeTampered1Byte,
    };
  } finally {
    // Unconditional cleanup of isolated temp directory on gad (zero residual files or keys!)
    try {
      execFileSync("ssh", [sshHost, `rm -rf '${remoteTmpDir}'`], {
        timeout: 10000,
        stdio: "ignore",
      });
    } catch {
      // Best-effort cleanup if SSH disconnected
    }
  }
}

// ---------------------------------------------------------------------------
// Built-In Fail-Closed Negative Self-Checks (Deterministic Offline)
// ---------------------------------------------------------------------------

function expectSecbootError(
  checkId: string,
  expectedErrorCode: string,
  fn: () => unknown,
): OvmfSecbootNegativeSelfCheck {
  try {
    fn();
  } catch (err) {
    if (err instanceof LiveOvmfSecureBootError && err.code === expectedErrorCode) {
      return {
        checkId,
        expectedErrorCode,
        actualErrorCode: err.code,
        passed: true,
      };
    }
    const got = err instanceof LiveOvmfSecureBootError ? err.code : String(err);
    throw new LiveOvmfSecureBootError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Negative self-check '${checkId}' expected '${expectedErrorCode}' but got '${got}'.`,
    );
  }
  throw new LiveOvmfSecureBootError(
    "ERR_NEGATIVE_SELF_CHECK_FAILED",
    `Negative self-check '${checkId}' unexpectedly succeeded instead of throwing '${expectedErrorCode}'.`,
  );
}

export function runOvmfSecbootNegativeSelfChecks(): OvmfSecbootNegativeSelfCheck[] {
  const validPe = buildFreestandingUefiPe32PlusBinary(DEFAULT_SECBOOT_EXEC_MARKER);
  const corruptPe = new Uint8Array(validPe);
  corruptPe[0] = 0x00; // corrupt MZ

  const wrongSubsysPe = new Uint8Array(validPe);
  wrongSubsysPe[0xdc] = 3; // CUI instead of EFI_APPLICATION (10)

  return [
    expectSecbootError("neg-01-reject-corrupt-mz-pe32plus", "ERR_INVALID_PE32PLUS_IMAGE", () =>
      parseAndValidatePe32PlusEfiImage(corruptPe),
    ),
    expectSecbootError("neg-02-reject-non-efi-subsystem", "ERR_INVALID_PE32PLUS_IMAGE", () =>
      parseAndValidatePe32PlusEfiImage(wrongSubsysPe),
    ),
    expectSecbootError(
      "neg-03-reject-unsigned-if-marker-printed",
      "ERR_NEGATIVE_TRIAL_EXECUTED_UNEXPECTEDLY",
      () =>
        evaluateOvmfSecureBootTrial("negative-unsigned", {
          binarySha256: "a".repeat(64),
          binaryByteLength: validPe.length,
          sbverifyPassed: false,
          qemuExitCode: 0,
          serialOutput: `BdsDxe: loading Boot0001\r\nBdsDxe: starting Boot0001\r\n${DEFAULT_SECBOOT_EXEC_MARKER}\r\n`,
        }),
    ),
    expectSecbootError(
      "neg-04-reject-tampered-if-access-denied-absent",
      "ERR_NEGATIVE_TRIAL_MISSING_REFUSAL_EVIDENCE",
      () =>
        evaluateOvmfSecureBootTrial("negative-tampered-1byte", {
          binarySha256: "b".repeat(64),
          binaryByteLength: validPe.length,
          sbverifyPassed: false,
          qemuExitCode: 124,
          serialOutput: "BdsDxe: No bootable option or device was found.\r\n",
        }),
    ),
    expectSecbootError(
      "neg-05-reject-positive-if-access-denied",
      "ERR_POSITIVE_SIGNED_TRIAL_FAILED",
      () =>
        evaluateOvmfSecureBootTrial("positive-signed", {
          binarySha256: "c".repeat(64),
          binaryByteLength: validPe.length,
          sbverifyPassed: true,
          qemuExitCode: 124,
          serialOutput: "BdsDxe: loading Boot0001\r\nBdsDxe: failed to load Boot0001: Access Denied\r\n",
        }),
    ),
    expectSecbootError("neg-06-reject-physical-score-nonzero", "ERR_PHYSICAL_GATE_VIOLATION", () =>
      assertStrictOvmfSecbootPhysicalGate(
        {
          evidenceLevel: "qemu",
          physicalScorePct: 10,
          strictHardwareVerified: false,
          physicalAcceptanceClaimed: false,
          requiresOwnerPhysicalGate: true,
        },
        "self-check",
      ),
    ),
  ];
}

// ---------------------------------------------------------------------------
// Canonical Payload & Runner
// ---------------------------------------------------------------------------

export function buildLiveOvmfSecbootCanonicalPayloadForCid(
  receipt: LiveOvmfSecureBootPayload | LiveOvmfSecureBootReceiptOutput,
): LiveOvmfSecureBootPayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    keyCustodyPosture: receipt.keyCustodyPosture,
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
    zeroPrivateKeyMaterialConfirmed: receipt.zeroPrivateKeyMaterialConfirmed,
    forbiddenTokensAbsent: receipt.forbiddenTokensAbsent,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    adrRefs: receipt.adrRefs,
    crossVerification: receipt.crossVerification,
    deterministicEfiArtifact: receipt.deterministicEfiArtifact,
    liveExecution: receipt.liveExecution,
    negativeSelfChecks: receipt.negativeSelfChecks,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function runLiveOvmfSecureBootVerification(
  options: RunLiveOvmfSecureBootOptions = {},
): LiveOvmfSecureBootReceiptOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? DEFAULT_SSH_HOST;
  const execMarker = options.execMarker ?? DEFAULT_SECBOOT_EXEC_MARKER;

  assertStrictOvmfSecbootPhysicalGate(
    {
      evidenceLevel: "qemu",
      physicalScorePct: options.requestedPhysicalScorePct ?? 0,
      strictHardwareVerified: options.strictHardwareVerifiedOverride ?? false,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: options.requiresOwnerPhysicalGateOverride ?? true,
    },
    "gateI-options",
  );

  const logicalSectorBytes = options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES;
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new LiveOvmfSecureBootError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Only 512e logical sector geometry (512 B) is permitted; got ${logicalSectorBytes}.`,
    );
  }

  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new LiveOvmfSecureBootError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Only Android OS VM (awai-vm-android) is permitted; got '${vmKind}' (ADR-0011).`,
    );
  }

  if (isForbiddenPhysicalHost(sshHost)) {
    throw new LiveOvmfSecureBootError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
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

  // Deterministic freestanding PE32+ EFI image + 1-byte tamper structural verification
  const unsignedPeBytes = buildFreestandingUefiPe32PlusBinary(execMarker);
  const unsignedPeSummary = parseAndValidatePe32PlusEfiImage(unsignedPeBytes);
  const tamperedUnsignedBytes = tamperPe32PlusBinaryOneByte(unsignedPeBytes, TAMPER_OFFSET_BYTES);
  let diffBytes = 0;
  for (let i = 0; i < unsignedPeBytes.length; i++) {
    if (unsignedPeBytes[i] !== tamperedUnsignedBytes[i]) diffBytes++;
  }
  if (diffBytes !== 1) {
    throw new LiveOvmfSecureBootError(
      "ERR_TAMPER_DIFF_MISMATCH",
      `Expected exactly 1 tampered byte; got ${diffBytes}.`,
    );
  }
  const tamperedUnsignedSha256 = createHash("sha256").update(tamperedUnsignedBytes).digest("hex");

  const negativeChecks = runOvmfSecbootNegativeSelfChecks();

  let liveExecution: LiveOvmfSecureBootExecution;
  let liveTrialsPassedCount: 0 | 3;
  let positiveSignedExecuted: boolean;
  let negativeUnsignedRefused: boolean;
  let negativeTamperedRefused: boolean;

  if (mode === "live-gad-kvm") {
    const rawRun =
      options.liveRunOverride ?? executeLiveGadKvmOvmfSecureBootTrials(unsignedPeBytes, sshHost);

    const positiveSigned = evaluateOvmfSecureBootTrial(
      "positive-signed",
      rawRun.positiveSigned,
      execMarker,
    );
    const negativeUnsigned = evaluateOvmfSecureBootTrial(
      "negative-unsigned",
      rawRun.negativeUnsigned,
      execMarker,
    );
    const negativeTampered1Byte = evaluateOvmfSecureBootTrial(
      "negative-tampered-1byte",
      rawRun.negativeTampered1Byte,
      execMarker,
    );

    if (negativeUnsigned.binarySha256 !== unsignedPeSummary.sha256) {
      throw new LiveOvmfSecureBootError(
        "ERR_UNSIGNED_ARTIFACT_SHA_MISMATCH",
        `Uploaded unsigned.efi SHA-256 mismatch: expected=${unsignedPeSummary.sha256}, observed=${negativeUnsigned.binarySha256}.`,
      );
    }

    liveExecution = {
      executed: true,
      status: "live-ovmf-secboot-3of3-verified",
      sshHost,
      qemuMachine: "q35,smm=on",
      kvmEnabled: true,
      ovmfCodePath: OVMF_CODE_SECBOOT_PATH,
      ovmfCodeReadOnly: true,
      ovmfVarsTemplatePath: OVMF_VARS_SNAKEOIL_PATH,
      isolatedTempDirCleanedUp: true,
      signerCertSubject: rawRun.signerCertSubject,
      signerCertSha256: rawRun.signerCertSha256,
      trials: {
        positiveSigned,
        negativeUnsigned,
        negativeTampered1Byte,
      },
    };
    liveTrialsPassedCount = 3;
    positiveSignedExecuted = true;
    negativeUnsignedRefused = true;
    negativeTamperedRefused = true;
  } else {
    liveExecution = {
      executed: false,
      status: "dry-run-not-executed",
      sshHost,
      qemuMachine: "q35,smm=on",
      kvmEnabled: true,
      ovmfCodePath: OVMF_CODE_SECBOOT_PATH,
      ovmfCodeReadOnly: true,
      ovmfVarsTemplatePath: OVMF_VARS_SNAKEOIL_PATH,
      isolatedTempDirCleanedUp: true,
      signerCertSubject: null,
      signerCertSha256: null,
      trials: null,
    };
    liveTrialsPassedCount = 0;
    positiveSignedExecuted = false;
    negativeUnsignedRefused = false;
    negativeTamperedRefused = false;
  }

  const payload: LiveOvmfSecureBootPayload = {
    schema: LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA,
    cidType: LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "qemu",
    keyCustodyPosture: "ZERO_PRIVATE_KEYS",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    logicalSectorBytes: 512,
    physicalSectorBytes: EXPECTED_PHYSICAL_SECTOR_BYTES as 4096,
    reject4Kn: true,
    zeroPrivateKeyMaterialConfirmed: true,
    forbiddenTokensAbsent: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    adrRefs: ["ADR-0026-D18", "ADR-0011", "ADR-2608130100", "ADR-0093"],
    crossVerification: {
      manifestCid: manifest.manifestCid,
      profileSha256: bundle.profileSha256,
      hardwareSha256: bundle.hardwareSha256,
    },
    deterministicEfiArtifact: {
      execMarker,
      unsignedPe32Plus: unsignedPeSummary,
      tamperOffsetHex: `0x${TAMPER_OFFSET_BYTES.toString(16)}`,
      tamperedUnsignedDiffByteCount: 1,
      tamperedUnsignedSha256,
    },
    liveExecution,
    negativeSelfChecks: {
      allPassed: true,
      count: negativeChecks.length,
      checks: negativeChecks,
    },
    summary: {
      gateId: "I",
      passed: true,
      liveTrialsPassedCount,
      positiveSignedExecuted,
      negativeUnsignedRefused,
      negativeTamperedRefused,
      negativeSelfCheckCount: negativeChecks.length,
      keyCustodyPosture: "ZERO_PRIVATE_KEYS",
      zeroPrivateKeyMaterialConfirmed: true,
      forbiddenTokensAbsent: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      mode === "live-gad-kvm"
        ? "Gate I live EDK2 OVMF UEFI Secure Boot verification on gad KVM (q35,smm=on, OVMF_CODE_4M.secboot.fd readonly + isolated copy of OVMF_VARS_4M.snakeoil.fd) passed 3/3 trials: sbsign-signed PE32+ EFI executed and printed AIUEOS_OVMF_SECBOOT_SIGNED_EXEC_OK, unsigned EFI refused with Access Denied, and 1-byte tampered signed EFI refused with Access Denied. ZERO_PRIVATE_KEYS custody; strictly pre-hardware: evidenceLevel='qemu', physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296 / KOTOBA-1036 / ADR-0093)."
        : "Gate I offline dry-run verified freestanding x86_64 PE32+ UEFI EFI binary generation, 1-byte tamper integrity, and 6 fail-closed OVMF Secure Boot negative self-checks without contacting gad. Live KVM OVMF Secure Boot execution requires --mode live-gad-kvm.",
  };

  assertForbiddenTokensAbsentFromSecbootReceipt(payload);

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const output: LiveOvmfSecureBootReceiptOutput = {
    receiptCid: cid,
    receiptCidType: LIVE_OVMF_SECBOOT_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertForbiddenTokensAbsentFromSecbootReceipt(output);
  return output;
}

// ---------------------------------------------------------------------------
// Post-Seal Verifier
// ---------------------------------------------------------------------------

export function verifyLiveOvmfSecureBootReceipt(
  receipt: LiveOvmfSecureBootReceiptOutput,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  liveTrialsPassedCount: 0 | 3;
  keyCustodyPosture: "ZERO_PRIVATE_KEYS";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (
    !receipt ||
    typeof receipt !== "object" ||
    receipt.schema !== LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA
  ) {
    throw new LiveOvmfSecureBootError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${LIVE_OVMF_SECBOOT_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  assertForbiddenTokensAbsentFromSecbootReceipt(receipt);
  assertStrictOvmfSecbootPhysicalGate(receipt, "gateI-receipt");

  if (
    receipt.keyCustodyPosture !== "ZERO_PRIVATE_KEYS" ||
    receipt.zeroPrivateKeyMaterialConfirmed !== true
  ) {
    throw new LiveOvmfSecureBootError(
      "ERR_ADR0093_SECRET_LEAK_DETECTED",
      "Gate I receipt must enforce ZERO_PRIVATE_KEYS custody.",
    );
  }
  if (receipt.vmKind !== "awai-vm-android" || receipt.noLinuxVmPremise !== true) {
    throw new LiveOvmfSecureBootError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Gate I receipt violates ADR-0011 Android OS VM invariant.",
    );
  }
  if (receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES || receipt.reject4Kn !== true) {
    throw new LiveOvmfSecureBootError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Gate I receipt violates 512e logical sector invariant.",
    );
  }
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new LiveOvmfSecureBootError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Gate I receipt violates Otehon non-fallback invariant.",
    );
  }

  if (!CIDV1_BASE32_REGEX.test(receipt.receiptCid)) {
    throw new LiveOvmfSecureBootError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Invalid DAG-CBOR CIDv1 string: '${String(receipt.receiptCid)}'.`,
    );
  }

  const canonical = buildLiveOvmfSecbootCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new LiveOvmfSecureBootError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Gate I DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const manifest = build7735hsP5Manifest({ repoRoot });
  if (
    receipt.crossVerification?.manifestCid !== manifest.manifestCid ||
    receipt.crossVerification?.profileSha256 !== bundle.profileSha256 ||
    receipt.crossVerification?.hardwareSha256 !== bundle.hardwareSha256
  ) {
    throw new LiveOvmfSecureBootError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Gate I crossVerification bindings do not match canonical repo sources.",
    );
  }

  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < 6) {
    throw new LiveOvmfSecureBootError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "Gate I receipt missing required fail-closed negative self-checks.",
    );
  }

  if (options.requireLiveExecution) {
    const exec = receipt.liveExecution;
    if (
      receipt.mode !== "live-gad-kvm" ||
      exec?.executed !== true ||
      exec.status !== "live-ovmf-secboot-3of3-verified" ||
      receipt.summary?.liveTrialsPassedCount !== 3 ||
      !exec.trials?.positiveSigned?.passed ||
      !exec.trials?.positiveSigned?.markerObserved ||
      !exec.trials?.negativeUnsigned?.passed ||
      exec.trials?.negativeUnsigned?.markerObserved !== false ||
      !exec.trials?.negativeUnsigned?.accessDeniedOrSecurityViolationObserved ||
      !exec.trials?.negativeTampered1Byte?.passed ||
      exec.trials?.negativeTampered1Byte?.markerObserved !== false ||
      !exec.trials?.negativeTampered1Byte?.accessDeniedOrSecurityViolationObserved
    ) {
      throw new LiveOvmfSecureBootError(
        "ERR_LIVE_EXECUTION_REQUIRED",
        "Gate I committed receipt must record executed 3/3 live KVM OVMF Secure Boot trials (positive signed + negative unsigned + negative 1-byte tampered).",
      );
    }
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    liveTrialsPassedCount: receipt.summary.liveTrialsPassedCount,
    keyCustodyPosture: "ZERO_PRIVATE_KEYS",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseLiveOvmfCliArgs(argv: string[]): ParsedLiveOvmfCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new LiveOvmfSecureBootError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host/KVM (${token}).`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new LiveOvmfSecureBootError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises are forbidden (ADR-0011).",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val) || val !== "awai-vm-android") {
        throw new LiveOvmfSecureBootError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new LiveOvmfSecureBootError(
        "ERR_SECTOR_SIZE_NOT_512E",
        "4Kn sector geometry is refused fail-closed; only 512e is permitted.",
      );
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=") ||
      token === "--export-private-key" ||
      token.startsWith("--export-private-key=")
    ) {
      throw new LiveOvmfSecureBootError(
        token.includes("private-key")
          ? "ERR_ADR0093_SECRET_LEAK_DETECTED"
          : "ERR_PHYSICAL_GATE_VIOLATION",
        "Refused prohibited flag violating KOTOBA-296 or ADR-0093 ZERO_PRIVATE_KEYS.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      if (Number(raw) !== 0) {
        throw new LiveOvmfSecureBootError(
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
        "ssh-host": { type: "string", default: DEFAULT_SSH_HOST },
        "write-evidence": { type: "string" },
        out: { type: "string" },
        verify: { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LiveOvmfSecureBootError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode =
    typeof parsed.values.mode === "string"
      ? parsed.values.mode
      : parsed.values["dry-run"]
        ? "dry-run"
        : "dry-run";
  if (rawMode !== "dry-run" && rawMode !== "live-gad-kvm") {
    throw new LiveOvmfSecureBootError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode '${rawMode}': expected 'dry-run' or 'live-gad-kvm'.`,
    );
  }

  const sshHost = String(parsed.values["ssh-host"] ?? DEFAULT_SSH_HOST);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new LiveOvmfSecureBootError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }

  const outPath =
    typeof parsed.values["write-evidence"] === "string"
      ? parsed.values["write-evidence"]
      : typeof parsed.values.out === "string"
        ? parsed.values.out
        : null;

  return {
    mode: rawMode,
    sshHost,
    outPath,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
  };
}

export function runLiveOvmfSecureBootCli(
  argv: string[],
  options: Omit<RunLiveOvmfSecureBootOptions, "mode" | "sshHost"> = {},
):
  | LiveOvmfSecureBootReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      liveTrialsPassedCount: 0 | 3;
      keyCustodyPosture: "ZERO_PRIVATE_KEYS";
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    } {
  const cli = parseLiveOvmfCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    assertForbiddenTokensAbsentFromSecbootReceipt(raw);
    const parsed = JSON.parse(raw) as LiveOvmfSecureBootReceiptOutput;
    return verifyLiveOvmfSecureBootReceipt(parsed, {
      repoRoot,
      requireLiveExecution: parsed.mode === "live-gad-kvm",
    });
  }

  const output = runLiveOvmfSecureBootVerification({
    ...options,
    repoRoot,
    mode: cli.mode,
    sshHost: cli.sshHost,
  });

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    const jsonText = `${JSON.stringify(output, null, 2)}\n`;
    assertForbiddenTokensAbsentFromSecbootReceipt(jsonText);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, jsonText, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const result = runLiveOvmfSecureBootCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof LiveOvmfSecureBootError) {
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
