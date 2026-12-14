import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  fstatSync,
  ftruncateSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { createConnection, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { build7735hsP5Manifest } from "./build-7735hs-p5-manifest.mts";
import {
  assertLogicalSector512e,
  assertNoLinuxVmPremise,
  assertNoOtehonFallback,
  detectHostQemuTooling,
  evaluateQemuMimic,
  loadAndValidateDistributionProfile,
  type GptPartitionSpec,
  type HostQemuTooling,
  type QemuMimicReceiptInput,
} from "./p5-7735hs-accept.mts";
import { runQemuProbe } from "./run-7735hs-qemu-oracle.mts";

// ---------------------------------------------------------------------------
// Error Type & Constants
// ---------------------------------------------------------------------------

export class LiveQemuError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "LiveQemuError";
    this.code = code;
  }
}

export const EXPECTED_512E_LOGICAL_SECTOR_BYTES = 512;
export const EXPECTED_512E_PHYSICAL_SECTOR_BYTES = 4096;
export const EXPECTED_NVME_SERIAL = "AIUEOS7735HS";
export const GPT_HEADER_SIGNATURE = "EFI PART";
export const GPT_HEADER_REVISION = 0x00010000;
export const GPT_HEADER_SIZE = 92;
export const GPT_ENTRY_COUNT = 128;
export const GPT_ENTRY_SIZE = 128;
export const GPT_ARRAY_BYTES = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE; // 16384 bytes = 32 sectors
export const GPT_ARRAY_SECTORS = GPT_ARRAY_BYTES / EXPECTED_512E_LOGICAL_SECTOR_BYTES; // 32
export const GPT_FIRST_USABLE_LBA = 2 + GPT_ARRAY_SECTORS; // 34

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];
const OVMF_CANDIDATE_PATHS = [
  "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
  "/usr/local/share/qemu/edk2-x86_64-code.fd",
  "/usr/share/OVMF/OVMF_CODE_4M.fd",
  "/usr/share/OVMF/OVMF_CODE.fd",
  "/usr/share/edk2/ovmf/OVMF_CODE.fd",
  "/usr/share/qemu/OVMF.fd",
];

// PCI class/vendor/device constants (QMP returns 16-bit base+subclass class codes)
const PCI_CLASS_HOST_BRIDGE = 0x0600;
const PCI_CLASS_NVME = 0x0108;
const PCI_CLASS_ETHERNET = 0x0200;
const PCI_CLASS_VGA = 0x0300;
const PCI_CLASS_DISPLAY_OTHER = 0x0380;
const PCI_VENDOR_INTEL = 0x8086;
const PCI_DEVICE_Q35_MCH = 0x29c0;
const PCI_DEVICE_E1000E = 0x10d3;

// ---------------------------------------------------------------------------
// Interfaces & Types
// ---------------------------------------------------------------------------

export interface ParsedLiveQemuCliArgs {
  live: boolean;
  dryRun: boolean;
  outPath: string | null;
  settleMs: number;
  maxWaitMs: number;
  qemuBinaryOverride: string | null;
  ovmfPathOverride: string | null;
}

export interface SparseGptBuildInput {
  diskBytes: number;
  logicalSectorBytes: number;
  physicalSectorBytes: number;
  diskGuid: string;
  partitions: GptPartitionSpec[];
  scaleIfSparseUnsupported?: boolean;
}

export interface GptVerificationSummary {
  valid: boolean;
  geometryMode: "exact-256gb-sparse" | "scaled-sparse";
  diskBytes: number;
  allocatedBytes: number;
  totalSectors: number;
  logicalSectorBytes: 512;
  physicalSectorBytes: number;
  diskGuid: string;
  protectiveMbrValid: boolean;
  primaryHeaderLba: number;
  backupHeaderLba: number;
  firstUsableLba: number;
  lastUsableLba: number;
  primaryHeaderCrc32Hex: string;
  backupHeaderCrc32Hex: string;
  partitionArrayCrc32Hex: string;
  primaryBackupArraysEqual: boolean;
  partitionCount: number;
  efiFat32Formatted: boolean;
  efiVolumeLabel: string;
  partitions: Array<{
    number: number;
    name: string;
    firstLba: number;
    lastLba: number;
    sectors: number;
    guid: string;
    typeGuid: string;
  }>;
}

export interface QmpPciDeviceSummary {
  bus: number;
  slot: number;
  function: number;
  bdf: string;
  qdevId: string;
  vendorId: number;
  vendorHex: string;
  deviceId: number;
  deviceHex: string;
  classCode: number;
  classHex: string;
  classDesc: string | null;
}

export interface QmpPciTopologyAssessment {
  deviceCount: number;
  hasQ35HostBridge: boolean;
  hasNvmeController: boolean;
  hasE1000eNic: boolean;
  hasGopOrVgaDisplay: boolean;
  allRequiredDevicesPresent: boolean;
  devices: QmpPciDeviceSummary[];
}

export interface QmpBlockDeviceSummary {
  device: string;
  qdev: string | null;
  inserted: boolean;
  driver: string | null;
  readOnly: boolean | null;
  virtualSizeBytes: number | null;
  actualSizeBytes: number | null;
}

export interface QmpBlockAssessment {
  blockDeviceCount: number;
  hasOvmfPflashReadOnly: boolean;
  hasNvme0Raw: boolean;
  nvme0VirtualSizeBytes: number | null;
  nvme0ActualSizeBytes: number | null;
  devices: QmpBlockDeviceSummary[];
}

export interface SerialCaptureSummary {
  captured: boolean;
  rawByteLength: number;
  sha256: string;
  lineCount: number;
  ovmfBdsObserved: boolean;
  nvmeBootEntryObserved: boolean;
  efiGptObserved: boolean;
  pxeFallbackObserved: boolean;
  markers: string[];
  excerpt: string;
}

export interface LiveQemuExecutionTelemetry {
  executed: boolean;
  status: "dry-run-verified" | "live-qmp-verified";
  qemuBinary: string;
  qemuVersion: string | null;
  ovmfCodePath: string;
  cpuModelUsed: string;
  qemuCommand: string[];
  qmpGreetingQemuVersion: string | null;
  qmpVmStatus: string | null;
  qmpVmRunning: boolean | null;
  qmpQuitIssued: boolean;
  qemuExitCode: number | null;
  pciTopology: QmpPciTopologyAssessment;
  blockDevices: QmpBlockAssessment;
  serial: SerialCaptureSummary;
}

export interface DryRunNegativeCheckResults {
  rejected4KnSectorSize: boolean;
  rejectedRetiredLinuxVm: boolean;
  rejectedPhysicalScorePromotion: boolean;
  qmpParserSelfCheckPassed: boolean;
}

export interface LiveQemuReceiptOutput {
  schema: "aiueos.7735hs-live-qemu-ovmf-receipt.v1";
  receiptCid: string;
  receiptCidType: ":cid/p5-7735hs-live-qemu-ovmf-receipt";
  dagCborSha256: string;
  dagCborByteLength: number;
  mode: "live" | "dry-run";
  evidenceLevel: "qemu";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  crossVerification: {
    manifestCid: string;
    p5AcceptReceiptCid: string;
    qemuOracleReceiptCid: string;
    profileSha256: string;
    hardwareSha256: string;
  };
  nvme512eGpt: GptVerificationSummary;
  liveExecution: LiveQemuExecutionTelemetry;
  dryRunSelfChecks: DryRunNegativeCheckResults;
  note: string;
}

export interface LiveQemuRunnerOptions {
  repoRoot?: string;
  detectQemuFn?: () => HostQemuTooling;
  executeLiveFn?: (params: {
    qemuBinary: string;
    ovmfCodePath: string;
    diskImagePath: string;
    tempDir: string;
    settleMs: number;
    maxWaitMs: number;
    expectedDiskBytes: number;
  }) => Promise<LiveQemuExecutionTelemetry>;
}

// ---------------------------------------------------------------------------
// Anti-Conflation & Invariant Guards (KOTOBA-296 / ADR-0011 / AWAI-160)
// ---------------------------------------------------------------------------

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((t) => lower === t || lower.includes(t)) ||
    lower.includes("linux")
  );
}

export function assertNoPhysicalPromotion(candidate: {
  evidenceLevel?: unknown;
  physicalScorePct?: unknown;
  strictHardwareVerified?: unknown;
  physicalAcceptanceClaimed?: unknown;
  requiresOwnerPhysicalGate?: unknown;
}): void {
  if (candidate.evidenceLevel !== "qemu") {
    throw new LiveQemuError(
      "ERR_EVIDENCE_CONFLATION",
      `Live QEMU/OVMF smoke must stay evidenceLevel='qemu'; refused '${String(candidate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (candidate.physicalScorePct !== 0) {
    throw new LiveQemuError(
      "ERR_EVIDENCE_CONFLATION",
      `Refused physicalScorePct=${String(candidate.physicalScorePct)}: QEMU live telemetry can never promote physical 7735HS score above 0 (KOTOBA-296).`,
    );
  }
  if (candidate.strictHardwareVerified !== false) {
    throw new LiveQemuError(
      "ERR_EVIDENCE_CONFLATION",
      "Refused strictHardwareVerified=true: QEMU live smoke never satisfies physical hardware verification (KOTOBA-296).",
    );
  }
  if (candidate.physicalAcceptanceClaimed !== false) {
    throw new LiveQemuError(
      "ERR_EVIDENCE_CONFLATION",
      "Refused physicalAcceptanceClaimed=true in QEMU live smoke (KOTOBA-296).",
    );
  }
  if (candidate.requiresOwnerPhysicalGate !== true) {
    throw new LiveQemuError(
      "ERR_EVIDENCE_CONFLATION",
      "Refused requiresOwnerPhysicalGate=false: physical 7735HS acceptance requires owner physical gate (KOTOBA-296).",
    );
  }
}

export function assertStrict512eSectorGeometry(
  logicalSectorBytes: unknown,
  physicalSectorBytes: unknown,
  context: string,
): void {
  if (logicalSectorBytes !== EXPECTED_512E_LOGICAL_SECTOR_BYTES) {
    throw new LiveQemuError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `${context}: logicalSectorBytes must be 512 (512e); refused ${String(logicalSectorBytes)} (4Kn disks are rejected fail-closed).`,
    );
  }
  if (
    typeof physicalSectorBytes !== "number" ||
    !Number.isInteger(physicalSectorBytes) ||
    physicalSectorBytes < 512 ||
    physicalSectorBytes % 512 !== 0
  ) {
    throw new LiveQemuError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `${context}: invalid physicalSectorBytes=${String(physicalSectorBytes)}.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parser
// ---------------------------------------------------------------------------

export function parseLiveQemuCliArgs(argv: string[]): ParsedLiveQemuCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    const lower = token.toLowerCase();

    if (FORBIDDEN_PHYSICAL_HOST_TOKENS.some((host) => lower.includes(host))) {
      throw new LiveQemuError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host/KVM target (${token}); this runner never touches physical 7735hs-609d34 (10.10.10.99) or glkvm.local.`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new LiveQemuError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011; only Android OS VM / headless QEMU/OVMF is permitted.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const value = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(value)) {
        throw new LiveQemuError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${value}: Linux guest VMs are retired per ADR-0011; only awai-vm-android is permitted.`,
        );
      }
      if (value !== "awai-vm-android") {
        throw new LiveQemuError(
          "ERR_UNKNOWN_FLAG",
          `Unsupported --vm-kind=${value}; only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new LiveQemuError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (LineageOS 24 / network-awai/awai-os) is a read-only differential oracle only; runtime fallback is forbidden (AGENTS.md / ADR-0026 D18).",
      );
    }
    if (
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=") ||
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=")
    ) {
      throw new LiveQemuError(
        "ERR_EVIDENCE_CONFLATION",
        "KOTOBA-296 strictly forbids promoting QEMU/OVMF live smoke into physical 7735HS acceptance.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (!Number.isFinite(num) || num !== 0) {
        throw new LiveQemuError(
          "ERR_EVIDENCE_CONFLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain 0 in QEMU live smoke (KOTOBA-296).`,
        );
      }
    }
    if (token === "--logical-sector-bytes" || token.startsWith("--logical-sector-bytes=")) {
      const raw = token.includes("=")
        ? token.slice("--logical-sector-bytes=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (num !== 512) {
        throw new LiveQemuError(
          "ERR_SECTOR_SIZE_NOT_512E",
          `Refused --logical-sector-bytes=${raw}: only 512 (512e) is permitted; 4Kn is rejected fail-closed.`,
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
        live: { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        out: { type: "string" },
        "settle-ms": { type: "string" },
        "max-wait-ms": { type: "string" },
        "qemu-bin": { type: "string" },
        ovmf: { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
        "logical-sector-bytes": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LiveQemuError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const live = Boolean(parsed.values.live);
  const dryRun = Boolean(parsed.values["dry-run"]);

  if (live && dryRun) {
    throw new LiveQemuError(
      "ERR_CONFLICTING_MODES",
      "Pass exactly one of --live or --dry-run (not both).",
    );
  }
  if (!live && !dryRun) {
    throw new LiveQemuError(
      "ERR_MISSING_MODE",
      "Specify --live (real QEMU/OVMF smoke) or --dry-run (deterministic GPT/QMP/negative checks without launching QEMU).",
    );
  }

  const settleMs =
    typeof parsed.values["settle-ms"] === "string" ? Number(parsed.values["settle-ms"]) : 3000;
  const maxWaitMs =
    typeof parsed.values["max-wait-ms"] === "string" ? Number(parsed.values["max-wait-ms"]) : 8000;
  if (!Number.isInteger(settleMs) || settleMs < 500 || settleMs > 20000) {
    throw new LiveQemuError(
      "ERR_INVALID_TIMEOUT",
      `--settle-ms must be an integer between 500 and 20000, got ${String(parsed.values["settle-ms"])}.`,
    );
  }
  if (!Number.isInteger(maxWaitMs) || maxWaitMs < settleMs || maxWaitMs > 30000) {
    throw new LiveQemuError(
      "ERR_INVALID_TIMEOUT",
      `--max-wait-ms must be an integer between settleMs (${settleMs}) and 30000, got ${String(parsed.values["max-wait-ms"])}.`,
    );
  }

  return {
    live,
    dryRun,
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
    settleMs,
    maxWaitMs,
    qemuBinaryOverride:
      typeof parsed.values["qemu-bin"] === "string" ? parsed.values["qemu-bin"] : null,
    ovmfPathOverride: typeof parsed.values.ovmf === "string" ? parsed.values.ovmf : null,
  };
}

// ---------------------------------------------------------------------------
// IEEE 802.3 CRC32 & UEFI Mixed-Endian GUID Helpers
// ---------------------------------------------------------------------------

const CRC32_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc = CRC32_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function formatCrc32Hex(crc: number): string {
  return `0x${(crc >>> 0).toString(16).padStart(8, "0")}`;
}

export function encodeUefiGuid(uuid: string): Uint8Array {
  const clean = uuid.trim().toUpperCase();
  const match = /^([0-9A-F]{8})-([0-9A-F]{4})-([0-9A-F]{4})-([0-9A-F]{4})-([0-9A-F]{12})$/.exec(
    clean,
  );
  if (!match) {
    throw new LiveQemuError("ERR_INVALID_GUID", `Invalid UEFI GUID string: '${uuid}'.`);
  }
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  view.setUint32(0, parseInt(match[1], 16), true); // Data1 LE
  view.setUint16(4, parseInt(match[2], 16), true); // Data2 LE
  view.setUint16(6, parseInt(match[3], 16), true); // Data3 LE
  const part4 = match[4];
  out[8] = parseInt(part4.slice(0, 2), 16);
  out[9] = parseInt(part4.slice(2, 4), 16);
  const part5 = match[5];
  for (let i = 0; i < 6; i++) {
    out[10 + i] = parseInt(part5.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function decodeUefiGuid(bytes: Uint8Array, offset = 0): string {
  if (bytes.length - offset < 16) {
    throw new LiveQemuError("ERR_INVALID_GUID", "Buffer too small to decode 16-byte UEFI GUID.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 16);
  const d1 = view.getUint32(0, true).toString(16).padStart(8, "0");
  const d2 = view.getUint16(4, true).toString(16).padStart(4, "0");
  const d3 = view.getUint16(6, true).toString(16).padStart(4, "0");
  const d4 =
    bytes[offset + 8].toString(16).padStart(2, "0") +
    bytes[offset + 9].toString(16).padStart(2, "0");
  let d5 = "";
  for (let i = 0; i < 6; i++) {
    d5 += bytes[offset + 10 + i].toString(16).padStart(2, "0");
  }
  return `${d1}-${d2}-${d3}-${d4}-${d5}`.toUpperCase();
}

// ---------------------------------------------------------------------------
// Protective MBR, Primary/Backup GPT & Minimal FAT32 EFI Partition Builder
// ---------------------------------------------------------------------------

function buildProtectiveMbr(totalSectors: number): Uint8Array {
  const mbr = new Uint8Array(512);
  const view = new DataView(mbr.buffer);
  // Partition entry 1 at offset 446: Protective GPT (type 0xEE)
  mbr[446 + 0] = 0x00; // non-bootable
  mbr[446 + 1] = 0x00; // starting head
  mbr[446 + 2] = 0x02; // starting sector (CHS 0/0/2 -> LBA 1)
  mbr[446 + 3] = 0x00; // starting cylinder
  mbr[446 + 4] = 0xee; // GPT Protective MBR type
  mbr[446 + 5] = 0xff; // ending head
  mbr[446 + 6] = 0xff; // ending sector
  mbr[446 + 7] = 0xff; // ending cylinder
  view.setUint32(446 + 8, 1, true); // starting LBA = 1
  const sizeSectors = Math.min(0xffffffff, Math.max(1, totalSectors - 1));
  view.setUint32(446 + 12, sizeSectors, true);
  // MBR boot signature
  mbr[510] = 0x55;
  mbr[511] = 0xaa;
  return mbr;
}

function buildGptPartitionEntryArray(
  partitions: GptPartitionSpec[],
  firstUsableLba: number,
  lastUsableLba: number,
): Uint8Array {
  if (partitions.length === 0 || partitions.length > GPT_ENTRY_COUNT) {
    throw new LiveQemuError(
      "ERR_GPT_LAYOUT_INVALID",
      `Partition count must be in [1, ${GPT_ENTRY_COUNT}], got ${partitions.length}.`,
    );
  }

  // Validate non-overlapping LBAs & bounds before encoding
  const sorted = [...partitions].sort((a, b) => a.firstLba - b.firstLba);
  let prevLast = firstUsableLba - 1;
  for (const p of sorted) {
    if (!Number.isInteger(p.firstLba) || !Number.isInteger(p.sectors) || p.sectors <= 0) {
      throw new LiveQemuError(
        "ERR_GPT_LAYOUT_INVALID",
        `Invalid LBA/sectors for partition '${p.name}': firstLba=${p.firstLba}, sectors=${p.sectors}.`,
      );
    }
    const lastLba = p.firstLba + p.sectors - 1;
    if (p.firstLba < firstUsableLba || lastLba > lastUsableLba) {
      throw new LiveQemuError(
        "ERR_GPT_LAYOUT_INVALID",
        `Partition '${p.name}' [${p.firstLba}..${lastLba}] exceeds usable LBA range [${firstUsableLba}..${lastUsableLba}].`,
      );
    }
    if (p.firstLba <= prevLast) {
      throw new LiveQemuError(
        "ERR_GPT_LAYOUT_INVALID",
        `Partition '${p.name}' overlaps previous partition (firstLba=${p.firstLba} <= prevLast=${prevLast}).`,
      );
    }
    prevLast = lastLba;
  }

  const arrayBuf = new Uint8Array(GPT_ARRAY_BYTES);
  for (let i = 0; i < partitions.length; i++) {
    const p = partitions[i];
    const base = i * GPT_ENTRY_SIZE;
    const view = new DataView(arrayBuf.buffer, base, GPT_ENTRY_SIZE);
    arrayBuf.set(encodeUefiGuid(p.typeGuid), base + 0);
    arrayBuf.set(encodeUefiGuid(p.guid), base + 16);
    view.setBigUint64(32, BigInt(p.firstLba), true);
    view.setBigUint64(40, BigInt(p.firstLba + p.sectors - 1), true);
    view.setBigUint64(48, 0n, true); // attributes
    // UTF-16LE partition name (max 36 UTF-16 code units = 72 bytes)
    const maxChars = Math.min(35, p.name.length);
    for (let c = 0; c < maxChars; c++) {
      view.setUint16(56 + c * 2, p.name.charCodeAt(c), true);
    }
  }
  return arrayBuf;
}

function buildGptHeaderSector(params: {
  currentLba: number;
  backupLba: number;
  firstUsableLba: number;
  lastUsableLba: number;
  diskGuid: string;
  partitionEntryLba: number;
  partitionArrayCrc32: number;
}): { sector: Uint8Array; headerCrc32: number } {
  const sector = new Uint8Array(512);
  const view = new DataView(sector.buffer);

  for (let i = 0; i < GPT_HEADER_SIGNATURE.length; i++) {
    sector[i] = GPT_HEADER_SIGNATURE.charCodeAt(i);
  }
  view.setUint32(8, GPT_HEADER_REVISION, true);
  view.setUint32(12, GPT_HEADER_SIZE, true);
  view.setUint32(16, 0, true); // HeaderCRC32 placeholder
  view.setUint32(20, 0, true); // Reserved
  view.setBigUint64(24, BigInt(params.currentLba), true);
  view.setBigUint64(32, BigInt(params.backupLba), true);
  view.setBigUint64(40, BigInt(params.firstUsableLba), true);
  view.setBigUint64(48, BigInt(params.lastUsableLba), true);
  sector.set(encodeUefiGuid(params.diskGuid), 56);
  view.setBigUint64(72, BigInt(params.partitionEntryLba), true);
  view.setUint32(80, GPT_ENTRY_COUNT, true);
  view.setUint32(84, GPT_ENTRY_SIZE, true);
  view.setUint32(88, params.partitionArrayCrc32 >>> 0, true);

  const headerCrc32 = computeCrc32(sector.subarray(0, GPT_HEADER_SIZE));
  view.setUint32(16, headerCrc32, true);
  return { sector, headerCrc32 };
}

function writeMinimalFat32EfiPartition(
  fd: number,
  efiPartition: GptPartitionSpec,
  volumeLabel = "AIUEOS_EFI ",
): boolean {
  // FAT32 requires >= 65525 clusters. For 262144 sectors (128 MiB), SecPerClus=2 gives ~130032 clusters.
  const totalSectors = efiPartition.sectors;
  const reservedSectors = 32;
  const numFats = 2;
  const sectorsPerCluster = totalSectors >= 200_000 ? 2 : 1;
  const fatSizeSectors = Math.ceil(((totalSectors / sectorsPerCluster) * 4) / 512);
  const dataSectors = totalSectors - reservedSectors - numFats * fatSizeSectors;
  const clusterCount = Math.floor(dataSectors / sectorsPerCluster);
  if (clusterCount < 65525) {
    return false;
  }

  const label11 = volumeLabel.slice(0, 11).padEnd(11, " ");
  const partStartByte = efiPartition.firstLba * EXPECTED_512E_LOGICAL_SECTOR_BYTES;

  // Sector 0: FAT32 Boot Sector (BPB)
  const bpb = new Uint8Array(512);
  const bpbView = new DataView(bpb.buffer);
  bpb[0] = 0xeb;
  bpb[1] = 0x58;
  bpb[2] = 0x90;
  bpb.set(Buffer.from("AIUEOS77", "ascii"), 3);
  bpbView.setUint16(11, 512, true); // BytesPerSec
  bpb[13] = sectorsPerCluster; // SecPerClus
  bpbView.setUint16(14, reservedSectors, true); // RsvdSecCnt
  bpb[16] = numFats; // NumFATs
  bpbView.setUint16(17, 0, true); // RootEntCnt (0 for FAT32)
  bpbView.setUint16(19, 0, true); // TotSec16
  bpb[21] = 0xf8; // Media (fixed disk)
  bpbView.setUint16(22, 0, true); // FATSz16
  bpbView.setUint16(24, 63, true); // SecPerTrk
  bpbView.setUint16(26, 255, true); // NumHeads
  bpbView.setUint32(28, efiPartition.firstLba, true); // HiddSec
  bpbView.setUint32(32, totalSectors, true); // TotSec32
  bpbView.setUint32(36, fatSizeSectors, true); // FATSz32
  bpbView.setUint16(40, 0, true); // ExtFlags
  bpbView.setUint16(42, 0, true); // FSVer
  bpbView.setUint32(44, 2, true); // RootClus = 2
  bpbView.setUint16(48, 1, true); // FSInfo = sector 1
  bpbView.setUint16(50, 6, true); // BkBootSec = sector 6
  bpb[64] = 0x80; // DrvNum
  bpb[66] = 0x29; // BootSig
  bpbView.setUint32(67, 0x7735a10e, true); // VolID
  bpb.set(Buffer.from(label11, "ascii"), 71);
  bpb.set(Buffer.from("FAT32   ", "ascii"), 82);
  bpb[510] = 0x55;
  bpb[511] = 0xaa;

  // Sector 1: FSInfo
  const fsInfo = new Uint8Array(512);
  const fsInfoView = new DataView(fsInfo.buffer);
  fsInfoView.setUint32(0, 0x41615252, true); // LeadSig
  fsInfoView.setUint32(484, 0x61417272, true); // StrucSig
  fsInfoView.setUint32(488, clusterCount - 1, true); // Free_Count
  fsInfoView.setUint32(492, 3, true); // Nxt_Free
  fsInfo[510] = 0x55;
  fsInfo[511] = 0xaa;

  // FAT sector 0 (entries 0, 1, 2)
  const fatSector0 = new Uint8Array(512);
  const fatView = new DataView(fatSector0.buffer);
  fatView.setUint32(0, 0x0ffffff8, true);
  fatView.setUint32(4, 0x0fffffff, true);
  fatView.setUint32(8, 0x0fffffff, true); // Cluster 2 EOC (root directory)

  // Root directory sector (Volume label entry)
  const rootDir = new Uint8Array(512);
  rootDir.set(Buffer.from(label11, "ascii"), 0);
  rootDir[11] = 0x08; // ATTR_VOLUME_ID

  writeSync(fd, bpb, 0, 512, partStartByte);
  writeSync(fd, fsInfo, 0, 512, partStartByte + 512);
  writeSync(fd, bpb, 0, 512, partStartByte + 6 * 512);
  writeSync(fd, fsInfo, 0, 512, partStartByte + 7 * 512);
  writeSync(fd, fatSector0, 0, 512, partStartByte + reservedSectors * 512);
  writeSync(fd, fatSector0, 0, 512, partStartByte + (reservedSectors + fatSizeSectors) * 512);
  const rootLbaOffset = reservedSectors + numFats * fatSizeSectors;
  writeSync(fd, rootDir, 0, 512, partStartByte + rootLbaOffset * 512);
  return true;
}

export function buildSparse512eGptDiskImage(
  filePath: string,
  input: SparseGptBuildInput,
): GptVerificationSummary {
  assertStrict512eSectorGeometry(
    input.logicalSectorBytes,
    input.physicalSectorBytes,
    "buildSparse512eGptDiskImage",
  );

  if (
    !Number.isInteger(input.diskBytes) ||
    input.diskBytes <= 0 ||
    input.diskBytes % EXPECTED_512E_LOGICAL_SECTOR_BYTES !== 0
  ) {
    throw new LiveQemuError(
      "ERR_GPT_LAYOUT_INVALID",
      `diskBytes must be a positive multiple of 512, got ${String(input.diskBytes)}.`,
    );
  }

  let effectiveDiskBytes = input.diskBytes;
  let effectivePartitions = input.partitions;
  let geometryMode: "exact-256gb-sparse" | "scaled-sparse" = "exact-256gb-sparse";

  const fd = openSync(filePath, "w+");
  try {
    try {
      ftruncateSync(fd, effectiveDiskBytes);
    } catch (err) {
      if (!input.scaleIfSparseUnsupported) {
        throw err;
      }
      // Clean deterministic scaled fallback only if host tmpfs forbids 256 GiB sparse files
      geometryMode = "scaled-sparse";
      const scaledSectors = 131_072; // 64 MiB
      effectiveDiskBytes = scaledSectors * EXPECTED_512E_LOGICAL_SECTOR_BYTES;
      let cursor = 2048;
      effectivePartitions = input.partitions.map((p) => {
        const secs = p.name === "EFI" ? 4096 : 2048;
        const scaled: GptPartitionSpec = { ...p, firstLba: cursor, sectors: secs };
        cursor += secs;
        return scaled;
      });
      ftruncateSync(fd, effectiveDiskBytes);
    }

    const totalSectors = effectiveDiskBytes / EXPECTED_512E_LOGICAL_SECTOR_BYTES;
    const backupHeaderLba = totalSectors - 1;
    const backupArrayStartLba = totalSectors - 1 - GPT_ARRAY_SECTORS;
    const lastUsableLba = backupArrayStartLba - 1;

    const mbr = buildProtectiveMbr(totalSectors);
    const partArray = buildGptPartitionEntryArray(
      effectivePartitions,
      GPT_FIRST_USABLE_LBA,
      lastUsableLba,
    );
    const partArrayCrc32 = computeCrc32(partArray);

    const primaryHeader = buildGptHeaderSector({
      currentLba: 1,
      backupLba: backupHeaderLba,
      firstUsableLba: GPT_FIRST_USABLE_LBA,
      lastUsableLba,
      diskGuid: input.diskGuid,
      partitionEntryLba: 2,
      partitionArrayCrc32: partArrayCrc32,
    });

    const backupHeader = buildGptHeaderSector({
      currentLba: backupHeaderLba,
      backupLba: 1,
      firstUsableLba: GPT_FIRST_USABLE_LBA,
      lastUsableLba,
      diskGuid: input.diskGuid,
      partitionEntryLba: backupArrayStartLba,
      partitionArrayCrc32: partArrayCrc32,
    });

    // Write Protective MBR (LBA 0), Primary Header (LBA 1), Primary Array (LBA 2..33)
    writeSync(fd, mbr, 0, 512, 0);
    writeSync(fd, primaryHeader.sector, 0, 512, 512);
    writeSync(fd, partArray, 0, partArray.length, 2 * 512);

    // Write minimal FAT32 filesystem in EFI partition (if present and large enough)
    const efiPart = effectivePartitions.find((p) => p.name === "EFI");
    if (efiPart) {
      writeMinimalFat32EfiPartition(fd, efiPart);
    }

    // Write Backup Array and Backup Header at end of disk
    writeSync(fd, partArray, 0, partArray.length, backupArrayStartLba * 512);
    writeSync(fd, backupHeader.sector, 0, 512, backupHeaderLba * 512);
  } finally {
    closeSync(fd);
  }

  return verifySparse512eGptDiskImage(
    filePath,
    effectivePartitions,
    input.diskGuid,
    input.physicalSectorBytes,
    geometryMode,
  );
}

export function verifySparse512eGptDiskImage(
  filePath: string,
  expectedPartitions: GptPartitionSpec[],
  expectedDiskGuid: string,
  physicalSectorBytes: number,
  geometryMode: "exact-256gb-sparse" | "scaled-sparse" = "exact-256gb-sparse",
): GptVerificationSummary {
  const fd = openSync(filePath, "r");
  try {
    const st = fstatSync(fd);
    const diskBytes = st.size;
    const allocatedBytes = st.blocks * 512;
    if (diskBytes % 512 !== 0 || diskBytes < 512 * 68) {
      throw new LiveQemuError(
        "ERR_GPT_VERIFY_FAILED",
        `Invalid GPT image byte length: ${diskBytes}.`,
      );
    }
    const totalSectors = diskBytes / 512;
    const backupHeaderLba = totalSectors - 1;
    const backupArrayStartLba = totalSectors - 1 - GPT_ARRAY_SECTORS;

    const readAt = (byteOffset: number, length: number): Uint8Array => {
      const buf = new Uint8Array(length);
      const n = readSync(fd, buf, 0, length, byteOffset);
      if (n !== length) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `Short read at offset ${byteOffset}: expected ${length}, got ${n}.`,
        );
      }
      return buf;
    };

    // 1. Protective MBR check
    const mbr = readAt(0, 512);
    const mbrView = new DataView(mbr.buffer);
    const protectiveMbrValid =
      mbr[446 + 4] === 0xee &&
      mbrView.getUint32(446 + 8, true) === 1 &&
      mbr[510] === 0x55 &&
      mbr[511] === 0xaa;
    if (!protectiveMbrValid) {
      throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", "Protective MBR signature/type 0xEE invalid.");
    }

    // 2. Primary & Backup GPT header CRC32 checks
    const parseHeader = (sector: Uint8Array, expectedCurrentLba: number, label: string) => {
      const sig = Buffer.from(sector.subarray(0, 8)).toString("ascii");
      if (sig !== GPT_HEADER_SIGNATURE) {
        throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", `${label}: bad GPT signature '${sig}'.`);
      }
      const view = new DataView(sector.buffer);
      const rev = view.getUint32(8, true);
      const hdrSize = view.getUint32(12, true);
      const storedCrc = view.getUint32(16, true);
      if (rev !== GPT_HEADER_REVISION || hdrSize !== GPT_HEADER_SIZE) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `${label}: unexpected revision/headerSize (${rev}/${hdrSize}).`,
        );
      }
      const copy = new Uint8Array(sector.subarray(0, hdrSize));
      new DataView(copy.buffer).setUint32(16, 0, true);
      const computedCrc = computeCrc32(copy);
      if (computedCrc !== storedCrc) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `${label}: header CRC32 mismatch (stored=${formatCrc32Hex(storedCrc)}, computed=${formatCrc32Hex(computedCrc)}).`,
        );
      }
      const currentLba = Number(view.getBigUint64(24, true));
      const backupLba = Number(view.getBigUint64(32, true));
      const firstUsableLba = Number(view.getBigUint64(40, true));
      const lastUsableLba = Number(view.getBigUint64(48, true));
      const diskGuid = decodeUefiGuid(sector, 56);
      const partEntryLba = Number(view.getBigUint64(72, true));
      const numEntries = view.getUint32(80, true);
      const entrySize = view.getUint32(84, true);
      const arrayCrc = view.getUint32(88, true);

      if (currentLba !== expectedCurrentLba) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `${label}: currentLba=${currentLba}, expected ${expectedCurrentLba}.`,
        );
      }
      if (numEntries !== GPT_ENTRY_COUNT || entrySize !== GPT_ENTRY_SIZE) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `${label}: expected 128x128 partition array, got ${numEntries}x${entrySize}.`,
        );
      }
      return {
        currentLba,
        backupLba,
        firstUsableLba,
        lastUsableLba,
        diskGuid,
        partEntryLba,
        headerCrc: storedCrc,
        arrayCrc,
      };
    };

    const primary = parseHeader(readAt(512, 512), 1, "Primary GPT");
    const backup = parseHeader(readAt(backupHeaderLba * 512, 512), backupHeaderLba, "Backup GPT");

    if (primary.diskGuid !== expectedDiskGuid.trim().toUpperCase()) {
      throw new LiveQemuError(
        "ERR_GPT_VERIFY_FAILED",
        `Disk GUID mismatch: expected ${expectedDiskGuid}, got ${primary.diskGuid}.`,
      );
    }
    if (backup.diskGuid !== primary.diskGuid || backup.backupLba !== 1) {
      throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", "Backup GPT header does not mirror Primary.");
    }

    // 3. Primary & Backup partition array CRC32 + byte equality
    const primaryArray = readAt(2 * 512, GPT_ARRAY_BYTES);
    const backupArray = readAt(backupArrayStartLba * 512, GPT_ARRAY_BYTES);
    const computedPrimaryArrCrc = computeCrc32(primaryArray);
    const computedBackupArrCrc = computeCrc32(backupArray);

    if (computedPrimaryArrCrc !== primary.arrayCrc) {
      throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", "Primary GPT partition array CRC32 mismatch.");
    }
    if (computedBackupArrCrc !== backup.arrayCrc) {
      throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", "Backup GPT partition array CRC32 mismatch.");
    }
    const primaryBackupArraysEqual = Buffer.compare(primaryArray, backupArray) === 0;
    if (!primaryBackupArraysEqual) {
      throw new LiveQemuError("ERR_GPT_VERIFY_FAILED", "Primary and Backup GPT arrays differ.");
    }

    // 4. Decode and verify all 14 partitions
    const decodedPartitions: GptVerificationSummary["partitions"] = [];
    for (let i = 0; i < GPT_ENTRY_COUNT; i++) {
      const base = i * GPT_ENTRY_SIZE;
      const typeGuid = decodeUefiGuid(primaryArray, base);
      if (typeGuid === "00000000-0000-0000-0000-000000000000") continue;
      const guid = decodeUefiGuid(primaryArray, base + 16);
      const view = new DataView(primaryArray.buffer, primaryArray.byteOffset + base, GPT_ENTRY_SIZE);
      const firstLba = Number(view.getBigUint64(32, true));
      const lastLba = Number(view.getBigUint64(40, true));
      let name = "";
      for (let c = 0; c < 36; c++) {
        const code = view.getUint16(56 + c * 2, true);
        if (code === 0) break;
        name += String.fromCharCode(code);
      }
      decodedPartitions.push({
        number: i + 1,
        name,
        firstLba,
        lastLba,
        sectors: lastLba - firstLba + 1,
        guid,
        typeGuid,
      });
    }

    if (decodedPartitions.length !== expectedPartitions.length) {
      throw new LiveQemuError(
        "ERR_GPT_VERIFY_FAILED",
        `Expected ${expectedPartitions.length} GPT partitions, decoded ${decodedPartitions.length}.`,
      );
    }

    for (let i = 0; i < expectedPartitions.length; i++) {
      const exp = expectedPartitions[i];
      const act = decodedPartitions[i];
      if (
        act.number !== exp.number ||
        act.name !== exp.name ||
        act.firstLba !== exp.firstLba ||
        act.sectors !== exp.sectors ||
        act.guid !== exp.guid.trim().toUpperCase() ||
        act.typeGuid !== exp.typeGuid.trim().toUpperCase()
      ) {
        throw new LiveQemuError(
          "ERR_GPT_VERIFY_FAILED",
          `Decoded GPT partition #${exp.number} (${exp.name}) does not match expected hardware-7735hs.json spec.`,
        );
      }
    }

    // 5. Check FAT32 boot sector in EFI partition
    let efiFat32Formatted = false;
    let efiVolumeLabel = "";
    const efiPart = decodedPartitions.find((p) => p.name === "EFI");
    if (efiPart) {
      const bpb = readAt(efiPart.firstLba * 512, 512);
      const fsType = Buffer.from(bpb.subarray(82, 90)).toString("ascii");
      if (fsType === "FAT32   " && bpb[510] === 0x55 && bpb[511] === 0xaa) {
        efiFat32Formatted = true;
        efiVolumeLabel = Buffer.from(bpb.subarray(71, 82)).toString("ascii").trim();
      }
    }

    return {
      valid: true,
      geometryMode,
      diskBytes,
      allocatedBytes,
      totalSectors,
      logicalSectorBytes: 512,
      physicalSectorBytes,
      diskGuid: primary.diskGuid,
      protectiveMbrValid,
      primaryHeaderLba: primary.currentLba,
      backupHeaderLba: backup.currentLba,
      firstUsableLba: primary.firstUsableLba,
      lastUsableLba: primary.lastUsableLba,
      primaryHeaderCrc32Hex: formatCrc32Hex(primary.headerCrc),
      backupHeaderCrc32Hex: formatCrc32Hex(backup.headerCrc),
      partitionArrayCrc32Hex: formatCrc32Hex(primary.arrayCrc),
      primaryBackupArraysEqual,
      partitionCount: decodedPartitions.length,
      efiFat32Formatted,
      efiVolumeLabel,
      partitions: decodedPartitions,
    };
  } finally {
    closeSync(fd);
  }
}

// ---------------------------------------------------------------------------
// QMP Response Parsers (Pure & Deterministic)
// ---------------------------------------------------------------------------

interface RawQmpPciDevice {
  bus?: number;
  slot?: number;
  function?: number;
  qdev_id?: string;
  class_info?: { class?: number; desc?: string };
  id?: { vendor?: number; device?: number };
  pci_bridge?: { devices?: RawQmpPciDevice[] };
}

interface RawQmpPciBus {
  bus?: number;
  devices?: RawQmpPciDevice[];
}

export function parseQmpPciTopology(rawReturn: unknown): QmpPciTopologyAssessment {
  if (!Array.isArray(rawReturn)) {
    throw new LiveQemuError("ERR_QMP_PARSE", "query-pci return value is not an array.");
  }

  const devices: QmpPciDeviceSummary[] = [];

  const collect = (list: RawQmpPciDevice[], busNum: number): void => {
    for (const dev of list) {
      const slot = typeof dev.slot === "number" ? dev.slot : 0;
      const fn = typeof dev.function === "number" ? dev.function : 0;
      const bus = typeof dev.bus === "number" ? dev.bus : busNum;
      const vendorId = typeof dev.id?.vendor === "number" ? dev.id.vendor : 0;
      const deviceId = typeof dev.id?.device === "number" ? dev.id.device : 0;
      const classCode = typeof dev.class_info?.class === "number" ? dev.class_info.class : 0;
      const classDesc = typeof dev.class_info?.desc === "string" ? dev.class_info.desc : null;
      const qdevId = typeof dev.qdev_id === "string" ? dev.qdev_id : "";

      devices.push({
        bus,
        slot,
        function: fn,
        bdf: `${bus.toString(16).padStart(2, "0")}:${slot.toString(16).padStart(2, "0")}.${fn}`,
        qdevId,
        vendorId,
        vendorHex: `0x${vendorId.toString(16).padStart(4, "0")}`,
        deviceId,
        deviceHex: `0x${deviceId.toString(16).padStart(4, "0")}`,
        classCode,
        classHex: `0x${classCode.toString(16).padStart(4, "0")}`,
        classDesc,
      });

      if (Array.isArray(dev.pci_bridge?.devices)) {
        collect(dev.pci_bridge.devices, bus + 1);
      }
    }
  };

  for (const busEntry of rawReturn as RawQmpPciBus[]) {
    if (Array.isArray(busEntry?.devices)) {
      collect(busEntry.devices, typeof busEntry.bus === "number" ? busEntry.bus : 0);
    }
  }

  devices.sort((a, b) => a.bdf.localeCompare(b.bdf));

  const hasQ35HostBridge = devices.some(
    (d) =>
      d.classCode === PCI_CLASS_HOST_BRIDGE &&
      (d.vendorId === PCI_VENDOR_INTEL || d.deviceId === PCI_DEVICE_Q35_MCH),
  );
  const hasNvmeController = devices.some((d) => d.classCode === PCI_CLASS_NVME);
  const hasE1000eNic = devices.some(
    (d) =>
      d.classCode === PCI_CLASS_ETHERNET &&
      d.vendorId === PCI_VENDOR_INTEL &&
      d.deviceId === PCI_DEVICE_E1000E,
  );
  const hasGopOrVgaDisplay = devices.some(
    (d) => d.classCode === PCI_CLASS_VGA || d.classCode === PCI_CLASS_DISPLAY_OTHER,
  );

  return {
    deviceCount: devices.length,
    hasQ35HostBridge,
    hasNvmeController,
    hasE1000eNic,
    hasGopOrVgaDisplay,
    allRequiredDevicesPresent:
      hasQ35HostBridge && hasNvmeController && hasE1000eNic && hasGopOrVgaDisplay,
    devices,
  };
}

interface RawQmpBlockEntry {
  device?: string;
  qdev?: string;
  inserted?: {
    drv?: string;
    ro?: boolean;
    image?: {
      "virtual-size"?: number;
      "actual-size"?: number;
    };
  };
}

export function parseQmpBlockDevices(rawReturn: unknown): QmpBlockAssessment {
  if (!Array.isArray(rawReturn)) {
    throw new LiveQemuError("ERR_QMP_PARSE", "query-block return value is not an array.");
  }

  const devices: QmpBlockDeviceSummary[] = (rawReturn as RawQmpBlockEntry[])
    .map((entry) => ({
      device: typeof entry.device === "string" ? entry.device : "",
      qdev: typeof entry.qdev === "string" ? entry.qdev : null,
      inserted: Boolean(entry.inserted),
      driver: typeof entry.inserted?.drv === "string" ? entry.inserted.drv : null,
      readOnly: typeof entry.inserted?.ro === "boolean" ? entry.inserted.ro : null,
      virtualSizeBytes:
        typeof entry.inserted?.image?.["virtual-size"] === "number"
          ? entry.inserted.image["virtual-size"]
          : null,
      actualSizeBytes:
        typeof entry.inserted?.image?.["actual-size"] === "number"
          ? entry.inserted.image["actual-size"]
          : null,
    }))
    .sort((a, b) => a.device.localeCompare(b.device));

  const pflash = devices.find(
    (d) => d.device.startsWith("pflash") && d.inserted && d.readOnly === true,
  );
  const nvme0 = devices.find((d) => d.device === "nvme0" && d.inserted && d.driver === "raw");

  return {
    blockDeviceCount: devices.length,
    hasOvmfPflashReadOnly: Boolean(pflash),
    hasNvme0Raw: Boolean(nvme0),
    nvme0VirtualSizeBytes: nvme0?.virtualSizeBytes ?? null,
    nvme0ActualSizeBytes: nvme0?.actualSizeBytes ?? null,
    devices,
  };
}

export function sanitizeSerialOutput(rawBytes: Buffer, maxExcerptChars = 1024): SerialCaptureSummary {
  const sha256 = createHash("sha256").update(rawBytes).digest("hex");
  const rawText = rawBytes.toString("utf8");
  // Strip ANSI CSI/escape sequences and NUL bytes for clean readable excerpt
  const cleaned = rawText
    .replace(/\u001b\[[0-9;?=<>\u0020-\u002f]*[A-Za-z]/g, "")
    .replace(/\u001b[^[]/g, "")
    .replace(/\r/g, "")
    .replace(/\u0000/g, "");
  const lines = cleaned
    .split("\n")
    .map((l) => l.trimEnd())
    .filter((l) => l.trim().length > 0);

  const ovmfBdsObserved = /BdsDxe|UEFI|TianoCore|EDK II|EFI/i.test(cleaned);
  const nvmeBootEntryObserved =
    cleaned.includes(EXPECTED_NVME_SERIAL) || /NVMe\(/i.test(cleaned) || /UEFI QEMU NVMe/i.test(cleaned);
  const efiGptObserved = /HD\(\d+,GPT,/i.test(cleaned);
  const pxeFallbackObserved = /PXE over IPv4|PXE/i.test(cleaned);

  const markers: string[] = [];
  if (ovmfBdsObserved) markers.push("OVMF_UEFI_BDS_OBSERVED");
  if (nvmeBootEntryObserved) markers.push("OVMF_NVME_AIUEOS7735HS_ENUMERATED");
  if (efiGptObserved) markers.push("OVMF_GPT_ESP_PATH_OBSERVED");
  if (pxeFallbackObserved) markers.push("OVMF_PXE_E1000E_FALLBACK_OBSERVED");

  const joined = lines.join("\n");
  const excerpt =
    joined.length > maxExcerptChars ? `${joined.slice(0, maxExcerptChars)}...` : joined;

  return {
    captured: rawBytes.length > 0,
    rawByteLength: rawBytes.length,
    sha256,
    lineCount: lines.length,
    ovmfBdsObserved,
    nvmeBootEntryObserved,
    efiGptObserved,
    pxeFallbackObserved,
    markers,
    excerpt,
  };
}

// ---------------------------------------------------------------------------
// Pure Node QMP Unix Socket Client
// ---------------------------------------------------------------------------

interface QmpMessage {
  QMP?: {
    version?: {
      qemu?: { major?: number; minor?: number; micro?: number };
    };
  };
  return?: unknown;
  error?: { class?: string; desc?: string };
  event?: string;
}

class QmpClient {
  private readonly socket: Socket;
  private buffer = "";
  private readonly queue: QmpMessage[] = [];
  private waiter: { resolve: (msg: QmpMessage) => void; reject: (err: Error) => void } | null =
    null;
  private closedError: Error | null = null;

  constructor(socket: Socket) {
    this.socket = socket;
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      this.buffer += chunk;
      let idx: number;
      while ((idx = this.buffer.indexOf("\n")) !== -1) {
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        try {
          const parsed = JSON.parse(line) as QmpMessage;
          if (this.waiter) {
            const w = this.waiter;
            this.waiter = null;
            w.resolve(parsed);
          } else {
            this.queue.push(parsed);
          }
        } catch (err) {
          const parseErr = new LiveQemuError(
            "ERR_QMP_PROTOCOL",
            `Invalid JSON from QMP socket: ${err instanceof Error ? err.message : String(err)}`,
          );
          if (this.waiter) {
            const w = this.waiter;
            this.waiter = null;
            w.reject(parseErr);
          }
        }
      }
    });
    socket.on("error", (err) => {
      this.closedError = err;
      if (this.waiter) {
        const w = this.waiter;
        this.waiter = null;
        w.reject(err);
      }
    });
    socket.on("close", () => {
      this.closedError = new LiveQemuError("ERR_QMP_CLOSED", "QMP socket closed unexpectedly.");
      if (this.waiter) {
        const w = this.waiter;
        this.waiter = null;
        w.reject(this.closedError);
      }
    });
  }

  static connect(sockPath: string, timeoutMs = 4000): Promise<QmpClient> {
    return new Promise((resolveConn, rejectConn) => {
      const sock = createConnection({ path: sockPath });
      const timer = setTimeout(() => {
        sock.destroy();
        rejectConn(
          new LiveQemuError("ERR_QMP_CONNECT_TIMEOUT", `Timed out connecting to QMP socket ${sockPath}.`),
        );
      }, timeoutMs);

      sock.once("connect", () => {
        clearTimeout(timer);
        resolveConn(new QmpClient(sock));
      });
      sock.once("error", (err) => {
        clearTimeout(timer);
        rejectConn(err);
      });
    });
  }

  nextMessage(timeoutMs = 5000): Promise<QmpMessage> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.closedError) {
      return Promise.reject(this.closedError);
    }
    return new Promise((resolveMsg, rejectMsg) => {
      const timer = setTimeout(() => {
        this.waiter = null;
        rejectMsg(new LiveQemuError("ERR_QMP_TIMEOUT", "Timed out waiting for QMP message."));
      }, timeoutMs);
      this.waiter = {
        resolve: (msg) => {
          clearTimeout(timer);
          resolveMsg(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          rejectMsg(err);
        },
      };
    });
  }

  async execute(command: string, args?: Record<string, unknown>, timeoutMs = 5000): Promise<unknown> {
    const payload = args ? { execute: command, arguments: args } : { execute: command };
    this.socket.write(`${JSON.stringify(payload)}\n`);
    while (true) {
      const msg = await this.nextMessage(timeoutMs);
      if (msg.event !== undefined) continue;
      if (msg.error) {
        throw new LiveQemuError(
          "ERR_QMP_COMMAND_FAILED",
          `QMP '${command}' failed: ${msg.error.class ?? "Unknown"}: ${msg.error.desc ?? ""}`,
        );
      }
      return msg.return;
    }
  }

  close(): void {
    this.socket.end();
    this.socket.destroy();
  }
}

// ---------------------------------------------------------------------------
// Real Headless QEMU + EDK2 OVMF Live Execution
// ---------------------------------------------------------------------------

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export function buildLiveQemuArgs(params: {
  cpuModel: string;
  ovmfCodePath: string;
  diskImagePath: string;
  serialLogPath: string;
  qmpSocketPath: string;
}): string[] {
  return [
    "-machine",
    "q35",
    "-cpu",
    params.cpuModel,
    "-m",
    "512",
    "-drive",
    `if=pflash,format=raw,readonly=on,file=${params.ovmfCodePath}`,
    "-drive",
    `id=nvme0,if=none,format=raw,file=${params.diskImagePath}`,
    "-device",
    `nvme,drive=nvme0,serial=${EXPECTED_NVME_SERIAL},logical_block_size=512,physical_block_size=4096`,
    "-device",
    "e1000e,netdev=n0",
    "-netdev",
    "user,id=n0,restrict=on",
    "-device",
    "bochs-display",
    "-display",
    "none",
    "-serial",
    `file:${params.serialLogPath}`,
    "-qmp",
    `unix:${params.qmpSocketPath},server,nowait`,
  ];
}

export function resolveOvmfCodePath(overridePath: string | null, detectedPath: string | null): string {
  if (overridePath) {
    if (!existsSync(overridePath)) {
      throw new LiveQemuError("ERR_OVMF_NOT_FOUND", `OVMF firmware file not found: ${overridePath}`);
    }
    return overridePath;
  }
  if (detectedPath && existsSync(detectedPath)) {
    return detectedPath;
  }
  for (const candidate of OVMF_CANDIDATE_PATHS) {
    if (existsSync(candidate)) return candidate;
  }
  throw new LiveQemuError(
    "ERR_OVMF_NOT_FOUND",
    `No EDK2 OVMF x86_64 code firmware found in standard locations (${OVMF_CANDIDATE_PATHS.join(", ")}).`,
  );
}

async function runSingleLiveQemuAttempt(params: {
  qemuBinary: string;
  qemuVersion: string | null;
  ovmfCodePath: string;
  diskImagePath: string;
  tempDir: string;
  cpuModel: string;
  settleMs: number;
  maxWaitMs: number;
}): Promise<LiveQemuExecutionTelemetry> {
  const qmpSocketPath = join(params.tempDir, `qmp-${params.cpuModel}.sock`);
  const serialLogPath = join(params.tempDir, `serial-${params.cpuModel}.log`);
  rmSync(qmpSocketPath, { force: true });
  rmSync(serialLogPath, { force: true });

  const qemuArgs = buildLiveQemuArgs({
    cpuModel: params.cpuModel,
    ovmfCodePath: params.ovmfCodePath,
    diskImagePath: params.diskImagePath,
    serialLogPath,
    qmpSocketPath,
  });

  const canonicalQemuCommand = [
    params.qemuBinary,
    ...buildLiveQemuArgs({
      cpuModel: params.cpuModel,
      ovmfCodePath: params.ovmfCodePath,
      diskImagePath: "<ephemeral-512e-gpt.img>",
      serialLogPath: "<ephemeral-serial.log>",
      qmpSocketPath: "<ephemeral-qmp.sock>",
    }),
  ];

  let child: ChildProcess | null = null;
  let client: QmpClient | null = null;
  let stderrText = "";
  let exitCode: number | null = null;

  try {
    child = spawn(params.qemuBinary, qemuArgs, {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const exitPromise = new Promise<number | null>((resolveExit) => {
      child!.once("exit", (code) => {
        exitCode = code;
        resolveExit(code);
      });
    });
    child.stderr?.on("data", (d: Buffer) => {
      stderrText += d.toString("utf8");
    });

    // Wait for QMP Unix socket to appear
    const sockDeadline = Date.now() + 4000;
    while (!existsSync(qmpSocketPath) && Date.now() < sockDeadline) {
      if (exitCode !== null) {
        throw new LiveQemuError(
          "ERR_QEMU_EXITED_EARLY",
          `QEMU (-cpu ${params.cpuModel}) exited with code ${exitCode} before QMP socket opened: ${stderrText.trim()}`,
        );
      }
      await sleepMs(50);
    }
    if (!existsSync(qmpSocketPath)) {
      throw new LiveQemuError(
        "ERR_QMP_SOCKET_MISSING",
        `QMP socket was not created within 4000ms: ${stderrText.trim()}`,
      );
    }

    client = await QmpClient.connect(qmpSocketPath);
    const greeting = await client.nextMessage(4000);
    const qVer = greeting.QMP?.version?.qemu;
    const qmpGreetingQemuVersion = qVer
      ? `${qVer.major ?? 0}.${qVer.minor ?? 0}.${qVer.micro ?? 0}`
      : null;

    await client.execute("qmp_capabilities");

    // Poll until UEFI firmware progresses to BDS/NVMe output or settleMs/maxWaitMs elapses
    const startTime = Date.now();
    const minSettleAt = startTime + Math.min(params.settleMs, 2000);
    const maxDeadline = startTime + params.maxWaitMs;
    while (Date.now() < maxDeadline) {
      if (exitCode !== null) break;
      const elapsed = Date.now() - startTime;
      if (elapsed >= params.settleMs) {
        if (existsSync(serialLogPath)) {
          const curBytes = readFileSync(serialLogPath);
          const curSerial = sanitizeSerialOutput(curBytes);
          if (curSerial.ovmfBdsObserved || elapsed >= params.maxWaitMs) {
            break;
          }
        } else if (elapsed >= params.settleMs + 1000) {
          break;
        }
      } else if (Date.now() >= minSettleAt && existsSync(serialLogPath)) {
        const curBytes = readFileSync(serialLogPath);
        const curSerial = sanitizeSerialOutput(curBytes);
        if (curSerial.ovmfBdsObserved && curSerial.nvmeBootEntryObserved) {
          // Give OVMF a brief 250ms window to flush trailing BDS line
          await sleepMs(250);
          break;
        }
      }
      await sleepMs(200);
    }

    const statusRaw = (await client.execute("query-status")) as {
      status?: string;
      running?: boolean;
    };
    const pciRaw = await client.execute("query-pci");
    const blockRaw = await client.execute("query-block");

    await client.execute("quit");
    client.close();
    client = null;

    const exited = await Promise.race([exitPromise, sleepMs(3000).then(() => "timeout" as const)]);
    if (exited === "timeout" && child && child.exitCode === null) {
      child.kill("SIGTERM");
      await Promise.race([exitPromise, sleepMs(1000)]);
    }

    const pciTopology = parseQmpPciTopology(pciRaw);
    const blockDevices = parseQmpBlockDevices(blockRaw);
    const serialBytes = existsSync(serialLogPath) ? readFileSync(serialLogPath) : Buffer.alloc(0);
    const serial = sanitizeSerialOutput(serialBytes);

    if (!pciTopology.allRequiredDevicesPresent) {
      throw new LiveQemuError(
        "ERR_QMP_PCI_TOPOLOGY_INCOMPLETE",
        `Live QMP query-pci missing required devices (q35=${pciTopology.hasQ35HostBridge}, nvme=${pciTopology.hasNvmeController}, e1000e=${pciTopology.hasE1000eNic}, display=${pciTopology.hasGopOrVgaDisplay}).`,
      );
    }
    if (!blockDevices.hasOvmfPflashReadOnly || !blockDevices.hasNvme0Raw) {
      throw new LiveQemuError(
        "ERR_QMP_BLOCK_INCOMPLETE",
        `Live QMP query-block missing required drives (ovmfPflashRo=${blockDevices.hasOvmfPflashReadOnly}, nvme0Raw=${blockDevices.hasNvme0Raw}).`,
      );
    }

    return {
      executed: true,
      status: "live-qmp-verified",
      qemuBinary: params.qemuBinary,
      qemuVersion: params.qemuVersion,
      ovmfCodePath: params.ovmfCodePath,
      cpuModelUsed: params.cpuModel,
      qemuCommand: canonicalQemuCommand,
      qmpGreetingQemuVersion,
      qmpVmStatus: typeof statusRaw?.status === "string" ? statusRaw.status : null,
      qmpVmRunning: typeof statusRaw?.running === "boolean" ? statusRaw.running : null,
      qmpQuitIssued: true,
      qemuExitCode: exitCode,
      pciTopology,
      blockDevices,
      serial,
    };
  } finally {
    if (client) {
      try {
        client.close();
      } catch {
        // ignore
      }
    }
    if (child && child.exitCode === null && !child.killed) {
      child.kill("SIGKILL");
    }
  }
}

export async function executeLiveQemuOvmfSmoke(params: {
  qemuBinary: string;
  qemuVersion: string | null;
  ovmfCodePath: string;
  diskImagePath: string;
  tempDir: string;
  settleMs: number;
  maxWaitMs: number;
}): Promise<LiveQemuExecutionTelemetry> {
  try {
    return await runSingleLiveQemuAttempt({ ...params, cpuModel: "max" });
  } catch (err) {
    if (err instanceof LiveQemuError && err.code === "ERR_QEMU_EXITED_EARLY") {
      return await runSingleLiveQemuAttempt({ ...params, cpuModel: "qemu64" });
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Deterministic Dry-Run Self-Checks (Negative Guards + QMP Parser Fixture)
// ---------------------------------------------------------------------------

export function runDeterministicSelfChecks(): DryRunNegativeCheckResults {
  let rejected4KnSectorSize = false;
  try {
    assertStrict512eSectorGeometry(4096, 4096, "dry-run-negative-4kn");
  } catch (err) {
    rejected4KnSectorSize = err instanceof LiveQemuError && err.code === "ERR_SECTOR_SIZE_NOT_512E";
  }

  let rejectedRetiredLinuxVm = false;
  try {
    parseLiveQemuCliArgs(["--dry-run", "--vm-kind", "awai-vm-linux"]);
  } catch (err) {
    rejectedRetiredLinuxVm =
      err instanceof LiveQemuError && err.code === "ERR_RETIRED_LINUX_VM_PREMISE";
  }

  let rejectedPhysicalScorePromotion = false;
  try {
    assertNoPhysicalPromotion({
      evidenceLevel: "qemu",
      physicalScorePct: 5,
      strictHardwareVerified: false,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: true,
    });
  } catch (err) {
    rejectedPhysicalScorePromotion =
      err instanceof LiveQemuError && err.code === "ERR_EVIDENCE_CONFLATION";
  }

  // Verify QMP PCI + block parsers against canonical q35+nvme+e1000e+bochs-display fixture
  const fixturePci = parseQmpPciTopology([
    {
      bus: 0,
      devices: [
        { slot: 0, function: 0, class_info: { class: 0x0600, desc: "Host bridge" }, id: { vendor: 0x8086, device: 0x29c0 } },
        { slot: 2, function: 0, class_info: { class: 0x0108 }, id: { vendor: 0x1b36, device: 0x0010 } },
        { slot: 3, function: 0, class_info: { class: 0x0200, desc: "Ethernet controller" }, id: { vendor: 0x8086, device: 0x10d3 } },
        { slot: 4, function: 0, class_info: { class: 0x0380, desc: "Display controller" }, id: { vendor: 0x1234, device: 0x1111 } },
      ],
    },
  ]);
  const fixtureBlock = parseQmpBlockDevices([
    { device: "pflash0", qdev: "/machine/system.flash0", inserted: { drv: "raw", ro: true, image: { "virtual-size": 3653632, "actual-size": 3653632 } } },
    { device: "nvme0", qdev: "/machine/peripheral-anon/device[0]", inserted: { drv: "raw", ro: false, image: { "virtual-size": 256060514304, "actual-size": 65536 } } },
  ]);
  const qmpParserSelfCheckPassed =
    fixturePci.allRequiredDevicesPresent &&
    fixtureBlock.hasOvmfPflashReadOnly &&
    fixtureBlock.hasNvme0Raw;

  if (
    !rejected4KnSectorSize ||
    !rejectedRetiredLinuxVm ||
    !rejectedPhysicalScorePromotion ||
    !qmpParserSelfCheckPassed
  ) {
    throw new LiveQemuError(
      "ERR_SELF_CHECK_FAILED",
      "One or more fail-closed negative or QMP parser self-checks failed.",
    );
  }

  return {
    rejected4KnSectorSize,
    rejectedRetiredLinuxVm,
    rejectedPhysicalScorePromotion,
    qmpParserSelfCheckPassed,
  };
}

// ---------------------------------------------------------------------------
// Top-Level Runner (Live + Dry-Run) with Ephemeral Cleanup & Cross-Verification
// ---------------------------------------------------------------------------

export async function run7735hsLiveQemu(
  argv: string[],
  options: LiveQemuRunnerOptions = {},
): Promise<LiveQemuReceiptOutput> {
  const cli = parseLiveQemuCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  // Load canonical distribution profile & hardware spec and verify all invariants
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");
  assertStrict512eSectorGeometry(
    bundle.hardware.storage.logicalSectorBytes,
    bundle.hardware.storage.physicalSectorBytes,
    "hardware-7735hs.json",
  );

  // Cross-verify against manifest builder and qemu-oracle runner
  const manifest = build7735hsP5Manifest({ repoRoot });
  const detectedTooling = (options.detectQemuFn ?? detectHostQemuTooling)();
  const qemuBinary = cli.qemuBinaryOverride ?? detectedTooling.qemuBinary;
  const ovmfCodePath = cli.live
    ? resolveOvmfCodePath(cli.ovmfPathOverride, detectedTooling.ovmfCodePath)
    : (cli.ovmfPathOverride ?? detectedTooling.ovmfCodePath ?? "<OVMF_CODE.fd>");

  const effectiveTooling: HostQemuTooling = {
    qemuBinary,
    qemuVersion: detectedTooling.qemuVersion,
    ovmfCodePath: cli.live ? ovmfCodePath : detectedTooling.ovmfCodePath,
    readyForLocalQemuRun: Boolean(qemuBinary && (cli.live ? ovmfCodePath : detectedTooling.ovmfCodePath)),
  };

  const dryRunSelfChecks = runDeterministicSelfChecks();

  // Build ephemeral sparse 512e 14-partition GPT raw disk image in os.tmpdir(), always removed in finally
  const tempDir = mkdtempSync(join(tmpdir(), "aiueos-7735hs-live-qemu-"));
  const diskImagePath = join(tempDir, "nvme-512e-14part-gpt.img");

  let gptSummary: GptVerificationSummary;
  let liveExecution: LiveQemuExecutionTelemetry;

  try {
    gptSummary = buildSparse512eGptDiskImage(diskImagePath, {
      diskBytes: bundle.hardware.storage.diskBytes,
      logicalSectorBytes: bundle.hardware.storage.logicalSectorBytes,
      physicalSectorBytes: bundle.hardware.storage.physicalSectorBytes,
      diskGuid: bundle.hardware.storage.gpt.diskGuid,
      partitions: bundle.hardware.storage.gpt.partitions,
      scaleIfSparseUnsupported: true,
    });

    if (cli.live) {
      if (!qemuBinary || !existsSync(qemuBinary)) {
        throw new LiveQemuError(
          "ERR_QEMU_BINARY_NOT_FOUND",
          `qemu-system-x86_64 binary not found (${String(qemuBinary)}).`,
        );
      }
      if (options.executeLiveFn) {
        liveExecution = await options.executeLiveFn({
          qemuBinary,
          ovmfCodePath,
          diskImagePath,
          tempDir,
          settleMs: cli.settleMs,
          maxWaitMs: cli.maxWaitMs,
          expectedDiskBytes: gptSummary.diskBytes,
        });
      } else {
        liveExecution = await executeLiveQemuOvmfSmoke({
          qemuBinary,
          qemuVersion: effectiveTooling.qemuVersion,
          ovmfCodePath,
          diskImagePath,
          tempDir,
          settleMs: cli.settleMs,
          maxWaitMs: cli.maxWaitMs,
        });
      }
    } else {
      const plannedCmd = [
        qemuBinary ?? "qemu-system-x86_64",
        ...buildLiveQemuArgs({
          cpuModel: "max",
          ovmfCodePath,
          diskImagePath: "<ephemeral-512e-gpt.img>",
          serialLogPath: "<ephemeral-serial.log>",
          qmpSocketPath: "<ephemeral-qmp.sock>",
        }),
      ];
      liveExecution = {
        executed: false,
        status: "dry-run-verified",
        qemuBinary: qemuBinary ?? "qemu-system-x86_64",
        qemuVersion: effectiveTooling.qemuVersion,
        ovmfCodePath,
        cpuModelUsed: "max",
        qemuCommand: plannedCmd,
        qmpGreetingQemuVersion: null,
        qmpVmStatus: null,
        qmpVmRunning: null,
        qmpQuitIssued: false,
        qemuExitCode: null,
        pciTopology: {
          deviceCount: 0,
          hasQ35HostBridge: false,
          hasNvmeController: false,
          hasE1000eNic: false,
          hasGopOrVgaDisplay: false,
          allRequiredDevicesPresent: false,
          devices: [],
        },
        blockDevices: {
          blockDeviceCount: 0,
          hasOvmfPflashReadOnly: false,
          hasNvme0Raw: false,
          nvme0VirtualSizeBytes: null,
          nvme0ActualSizeBytes: null,
          devices: [],
        },
        serial: {
          captured: false,
          rawByteLength: 0,
          sha256: createHash("sha256").update(Buffer.alloc(0)).digest("hex"),
          lineCount: 0,
          ovmfBdsObserved: false,
          nvmeBootEntryObserved: false,
          efiGptObserved: false,
          pxeFallbackObserved: false,
          markers: [],
          excerpt: "",
        },
      };
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }

  // Cross-verify against tools/p5-7735hs-accept.mts --mode qemu-mimic
  const bootMarkers = [
    "GPT_512E_14PART_CRC32_VERIFIED",
    ...(gptSummary.efiFat32Formatted ? ["EFI_FAT32_VOLUME_FORMATTED"] : []),
    ...(liveExecution.executed
      ? [
          "LIVE_QEMU_Q35_OVMF_QMP_VERIFIED",
          "LIVE_QMP_PCI_Q35_NVME_E1000E_DISPLAY_VERIFIED",
          ...liveExecution.serial.markers,
        ]
      : ["DRY_RUN_NEGATIVE_GUARDS_VERIFIED"]),
  ];

  const mimicReceiptInput: QemuMimicReceiptInput = {
    schema: "aiueos.qemu-mimic-receipt.v1",
    evidenceLevel: "qemu",
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    machine: "q35",
    firmware: "OVMF",
    storage: {
      device: "nvme",
      logicalSectorBytes: 512,
      physicalSectorBytes: bundle.hardware.storage.physicalSectorBytes,
      diskBytes: bundle.hardware.storage.diskBytes,
      gptPartitions: bundle.hardware.storage.gpt.partitions.map((p) => ({
        number: p.number,
        name: p.name,
        firstLba: p.firstLba,
        sectors: p.sectors,
        guid: p.guid,
        typeGuid: p.typeGuid,
      })),
    },
    nic: "e1000e",
    display: "gop",
    bootMarkers,
  };

  const p5Accept = evaluateQemuMimic(bundle, mimicReceiptInput, false, effectiveTooling);
  const qemuOracle = runQemuProbe({
    repoRoot,
    dryRun: !cli.live,
    detectQemuFn: () => effectiveTooling,
  });

  // Final fail-closed KOTOBA-296 anti-conflation gate before sealing receipt CID
  const evidenceGate = {
    evidenceLevel: "qemu" as const,
    physicalScorePct: 0 as const,
    strictHardwareVerified: false as const,
    physicalAcceptanceClaimed: false as const,
    requiresOwnerPhysicalGate: true as const,
  };
  assertNoPhysicalPromotion(evidenceGate);

  const note = cli.live
    ? "Live headless QEMU q35 + EDK2 OVMF + 512e 14-partition GPT NVMe + e1000e + bochs-display smoke verified via QMP and serial capture. Strictly evidenceLevel='qemu'; physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296)."
    : "Deterministic dry-run verified 512e 14-partition GPT MBR/CRC32 builder, QMP topology parsers, fail-closed negative guards (4Kn, awai-vm-linux, physical score promotion), and cross-harness bindings without launching QEMU. Strictly evidenceLevel='qemu'; physicalScorePct=0 (KOTOBA-296).";

  const canonicalPayloadForCid = {
    schema: "aiueos.7735hs-live-qemu-ovmf-receipt.v1",
    cidType: ":cid/p5-7735hs-live-qemu-ovmf-receipt",
    mode: cli.live ? "live" : "dry-run",
    ...evidenceGate,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    crossVerification: {
      manifestCid: manifest.manifestCid,
      p5AcceptReceiptCid: p5Accept.receiptCid,
      qemuOracleReceiptCid: qemuOracle.receiptCid,
      profileSha256: bundle.profileSha256,
      hardwareSha256: bundle.hardwareSha256,
    },
    nvme512eGpt: gptSummary,
    liveExecution,
    dryRunSelfChecks,
    note,
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalPayloadForCid as unknown as DagCborValue,
  );

  const output: LiveQemuReceiptOutput = {
    schema: "aiueos.7735hs-live-qemu-ovmf-receipt.v1",
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-live-qemu-ovmf-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    mode: cli.live ? "live" : "dry-run",
    evidenceLevel: "qemu",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    crossVerification: canonicalPayloadForCid.crossVerification,
    nvme512eGpt: gptSummary,
    liveExecution,
    dryRunSelfChecks,
    note,
  };

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, `${JSON.stringify(output, null, 2)}\n`, "utf8");
  }

  return output;
}

// ---------------------------------------------------------------------------
// Direct CLI Entrypoint
// ---------------------------------------------------------------------------

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  run7735hsLiveQemu(process.argv.slice(2))
    .then((output) => {
      process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    })
    .catch((err) => {
      if (err instanceof LiveQemuError) {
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
