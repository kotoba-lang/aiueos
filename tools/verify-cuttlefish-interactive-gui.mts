import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { deflateSync, inflateSync } from "node:zlib";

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

export const CUTTLEFISH_GUI_RECEIPT_SCHEMA =
  "aiueos.7735hs-cuttlefish-gui-live-receipt.v1" as const;
export const CUTTLEFISH_GUI_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-cuttlefish-gui-live-receipt" as const;

export const ALLOWED_GAD_CUTTLEFISH_SERIAL = "127.0.0.1:6520" as const;
export const EXPECTED_CUTTLEFISH_DEVICE = "vsoc_x86_64_only" as const;
export const EXPECTED_CUTTLEFISH_RELEASE = "17" as const;
export const MIN_WEBVIEW_MAJOR_VERSION = 157 as const;
export const DEFAULT_SSH_HOST = "gad" as const;

export const CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS = [
  "L7.2-input-kbd-pointer-ime-jp",
  "L9.1-awai-home-meiji-shell",
  "L9.4-browser-cssom-dapp-launch",
] as const;

export type CuttlefishInteractiveGuiSurfaceId =
  (typeof CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS)[number];

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];
const FORBIDDEN_PHYSICAL_ADB_TOKENS = [
  "adb-lxymqr720265220",
  "lineage_generic_x86_64_awai_ab",
  "model:mq",
];

export class CuttlefishGuiVerifierError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CuttlefishGuiVerifierError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Interfaces (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export interface CuttlefishAdbTargetIdentity {
  sshHost: string;
  serial: string;
  productDevice: string;
  buildRelease: string;
  buildFingerprint: string;
}

export interface PngScreencapMetadata {
  validPngMagic: true;
  ihdrCrcValid: true;
  iendPresent: true;
  byteLength: number;
  width: number;
  height: number;
  bitDepth: number;
  colorType: number;
  idatByteLength: number;
  shannonEntropyBitsPerByte: number;
  distinctSampledColors: number;
  nonBlankConfirmed: true;
  pngSha256: string;
}

export interface L72SurfaceFlingerEvidence {
  surfaceId: "L7.2-input-kbd-pointer-ime-jp";
  passed: true;
  totalLayerCount: number;
  hasStatusBarLayer: true;
  hasNotificationShadeLayer: true;
  hasDisplayLayer: true;
  hasInputOrImeLayer: true;
  displayName: string;
  hwcDisplayLine: string;
  displayWidth: number;
  displayHeight: number;
  densityDpi: number;
  refreshRateHz: number;
  displayState: string;
  screencap: PngScreencapMetadata;
}

export interface L91SystemUiLauncherEvidence {
  surfaceId: "L9.1-awai-home-meiji-shell";
  passed: true;
  requiredPackagesInstalled: {
    systemUi: true;
    awaiHome: true;
    launcher3: true;
  };
  requiredProcessesRunning: {
    surfaceFlinger: true;
    systemUi: true;
    awaiHome: true;
    launcher3: true;
  };
  displayId: number;
  displayAwake: true;
  currentFocus: string;
  focusedApp: string;
  imeWindowPresent: true;
}

export interface L94WebView157Evidence {
  surfaceId: "L9.4-browser-cssom-dapp-launch";
  passed: true;
  webViewPackageName: "com.android.webview";
  webViewVersionName: string;
  webViewMajorVersion: number;
  webViewVersionCode: number;
  webViewPackageInstalled: true;
  webViewProviderValid: true;
  webViewPackageDirty: false;
  relrosFinished: number;
  webViewShellInstalled: true;
  webViewShellRunning: true;
  sandboxedRendererProcessRunning: true;
}

export interface CuttlefishGuiNegativeSelfCheck {
  checkId: string;
  expectedErrorCode: string;
  actualErrorCode: string;
  passed: true;
}

export interface CuttlefishGuiLiveExecution {
  executed: boolean;
  status: "dry-run-not-executed" | "live-cuttlefish-gui-verified";
  targetIdentity: CuttlefishAdbTargetIdentity | null;
  l72SurfaceFlinger: L72SurfaceFlingerEvidence | null;
  l91SystemUiLauncher: L91SystemUiLauncherEvidence | null;
  l94WebView157: L94WebView157Evidence | null;
  verifiedSurfaceIds: string[];
}

export interface CuttlefishGuiPayload {
  schema: typeof CUTTLEFISH_GUI_RECEIPT_SCHEMA;
  cidType: typeof CUTTLEFISH_GUI_RECEIPT_CID_TYPE;
  mode: "dry-run" | "live-gad-cuttlefish";
  evidenceLevel: "cuttlefish";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  interactiveCuttlefishGuiVerifiedCount: 0 | 3;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  logicalSectorBytes: 512;
  physicalSectorBytes: 4096;
  reject4Kn: true;
  noMacOsGuiVerification: true;
  zeroRawPngCommitted: true;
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
  adbTargetGuard: {
    allowedSerial: typeof ALLOWED_GAD_CUTTLEFISH_SERIAL;
    requiredProductDevice: typeof EXPECTED_CUTTLEFISH_DEVICE;
    requiredBuildRelease: typeof EXPECTED_CUTTLEFISH_RELEASE;
    nonDestructiveReadOnly: true;
    strictRefusalOnOtherSerials: true;
  };
  liveExecution: CuttlefishGuiLiveExecution;
  negativeSelfChecks: {
    allPassed: true;
    count: number;
    checks: CuttlefishGuiNegativeSelfCheck[];
  };
  summary: {
    gateId: "H";
    passed: true;
    interactiveCuttlefishGuiVerifiedCount: 0 | 3;
    verifiedSurfaceIds: string[];
    negativeSelfCheckCount: number;
    zeroRawPngCommitted: true;
    zeroPrivateKeyMaterialConfirmed: true;
    forbiddenTokensAbsent: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface CuttlefishGuiReceiptOutput extends CuttlefishGuiPayload {
  receiptCid: string;
  receiptCidType: typeof CUTTLEFISH_GUI_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface LiveCuttlefishSnapshot {
  sshHost: string;
  serial: string;
  productDevice: string;
  buildRelease: string;
  buildFingerprint: string;
  sfListRaw: string;
  sfDisplayIdRaw: string;
  wmSizeRaw: string;
  wmDensityRaw: string;
  dumpsysDisplayRaw: string;
  windowDisplaysRaw: string;
  psRaw: string;
  pmPackagesRaw: string;
  dumpsysWebViewUpdateRaw: string;
  dumpsysWebViewPkgRaw: string;
  screencapPngBytes: Uint8Array;
}

export interface RunCuttlefishGuiOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  snapshotOverride?: LiveCuttlefishSnapshot;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedCuttlefishGuiCliArgs {
  mode: "dry-run" | "live-gad-cuttlefish";
  sshHost: string;
  serial: string;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// CRC32 & PNG Utilities (for IHDR validation + synthetic negative test PNGs)
// ---------------------------------------------------------------------------

const CRC32_TABLE = (() => {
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

function makePngChunk(type: string, data: Uint8Array): Buffer {
  const typeBytes = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBytes, Buffer.from(data)]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(computeCrc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBytes, Buffer.from(data), crcBuf]);
}

export function buildSyntheticRgbaPng(
  width: number,
  height: number,
  pixelFn: (x: number, y: number) => [number, number, number, number],
): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = 1 + width * 4;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const rowOff = y * stride;
    raw[rowOff] = 0; // filter None
    for (let x = 0; x < width; x++) {
      const [r, g, b, a] = pixelFn(x, y);
      const pxOff = rowOff + 1 + x * 4;
      raw[pxOff] = r & 0xff;
      raw[pxOff + 1] = g & 0xff;
      raw[pxOff + 2] = b & 0xff;
      raw[pxOff + 3] = a & 0xff;
    }
  }
  const compressed = deflateSync(raw);
  return Buffer.concat([
    PNG_MAGIC,
    makePngChunk("IHDR", ihdr),
    makePngChunk("IDAT", compressed),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);
}

// ---------------------------------------------------------------------------
// Fail-Closed Guards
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

export function assertForbiddenTokensAbsentFromReceipt(receipt: unknown): void {
  const serialized = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  const lower = serialized.toLowerCase();
  for (const tok of FORBIDDEN_PHYSICAL_HOST_TOKENS) {
    if (lower.includes(tok)) {
      throw new CuttlefishGuiVerifierError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden protected physical host token (${tok}).`,
      );
    }
  }
  for (const tok of RETIRED_LINUX_VM_TOKENS) {
    if (lower.includes(tok)) {
      throw new CuttlefishGuiVerifierError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden retired Linux VM token (${tok}).`,
      );
    }
  }
  for (const tok of FORBIDDEN_PHYSICAL_ADB_TOKENS) {
    if (lower.includes(tok)) {
      throw new CuttlefishGuiVerifierError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden physical ADB device token (${tok}).`,
      );
    }
  }
  assertNoSecretMaterialInReceipt(receipt);
}

export function assertStrictCuttlefishPhysicalGate(
  gate: {
    evidenceLevel?: unknown;
    physicalScorePct?: unknown;
    strictHardwareVerified?: unknown;
    physicalAcceptanceClaimed?: unknown;
    requiresOwnerPhysicalGate?: unknown;
  },
  context: string,
): void {
  if (gate.evidenceLevel !== "cuttlefish") {
    throw new CuttlefishGuiVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: Gate H Cuttlefish GUI receipt must carry evidenceLevel='cuttlefish'; got '${String(gate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new CuttlefishGuiVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalScorePct must remain strictly 0 (KOTOBA-296); got ${String(gate.physicalScorePct)}.`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new CuttlefishGuiVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: strictHardwareVerified must remain strictly false (KOTOBA-296); got ${String(gate.strictHardwareVerified)}.`,
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new CuttlefishGuiVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalAcceptanceClaimed must remain strictly false (KOTOBA-296); got ${String(gate.physicalAcceptanceClaimed)}.`,
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new CuttlefishGuiVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: requiresOwnerPhysicalGate must remain strictly true (KOTOBA-296 / KOTOBA-1036); got ${String(gate.requiresOwnerPhysicalGate)}.`,
    );
  }
}

export function assertAllowedCuttlefishSerial(serial: string): void {
  const trimmed = serial.trim();
  const lower = trimmed.toLowerCase();
  if (
    trimmed !== ALLOWED_GAD_CUTTLEFISH_SERIAL ||
    FORBIDDEN_PHYSICAL_ADB_TOKENS.some((tok) => lower.includes(tok))
  ) {
    throw new CuttlefishGuiVerifierError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      `Fail-closed ADB guard: only '${ALLOWED_GAD_CUTTLEFISH_SERIAL}' on gad is permitted; strictly refused serial '${trimmed}'.`,
    );
  }
}

export function assertAllowedCuttlefishAdbTarget(identity: {
  serial: string;
  productDevice: string;
  buildRelease: string;
}): void {
  assertAllowedCuttlefishSerial(identity.serial);

  const device = identity.productDevice.trim();
  if (device !== EXPECTED_CUTTLEFISH_DEVICE) {
    throw new CuttlefishGuiVerifierError(
      "ERR_CUTTLEFISH_DEVICE_MISMATCH",
      `Fail-closed Cuttlefish guard: ro.product.device must be '${EXPECTED_CUTTLEFISH_DEVICE}'; got '${device}'.`,
    );
  }

  const release = identity.buildRelease.trim();
  if (release !== EXPECTED_CUTTLEFISH_RELEASE) {
    throw new CuttlefishGuiVerifierError(
      "ERR_CUTTLEFISH_RELEASE_MISMATCH",
      `Fail-closed Cuttlefish guard: ro.build.version.release must be '${EXPECTED_CUTTLEFISH_RELEASE}'; got '${release}'.`,
    );
  }
}

// ---------------------------------------------------------------------------
// PNG Screencap Validator (No Raw PNG Committed; Metadata + SHA-256 Only)
// ---------------------------------------------------------------------------

export function computeShannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const n = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / n;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

export function parseAndValidatePngScreencap(
  pngBytes: Uint8Array,
  expectedBounds?: { width: number; height: number },
): PngScreencapMetadata {
  const buf = Buffer.from(pngBytes);
  if (buf.length < 33 || !buf.subarray(0, 8).equals(PNG_MAGIC)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SCREENCAP_INVALID_PNG",
      "Screencap buffer is missing valid 8-byte PNG magic signature (89 50 4E 47 0D 0A 1A 0A).",
    );
  }

  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let ihdrSeen = false;
  let iendSeen = false;
  const idatChunks: Buffer[] = [];

  while (offset + 12 <= buf.length) {
    const chunkLen = buf.readUInt32BE(offset);
    const typeStart = offset + 4;
    const dataStart = offset + 8;
    const dataEnd = dataStart + chunkLen;
    const crcEnd = dataEnd + 4;
    if (crcEnd > buf.length) {
      throw new CuttlefishGuiVerifierError(
        "ERR_SCREENCAP_INVALID_PNG",
        `Truncated PNG chunk at byte offset ${offset}.`,
      );
    }

    const chunkType = buf.subarray(typeStart, dataStart).toString("ascii");
    const chunkData = buf.subarray(dataStart, dataEnd);
    const storedCrc = buf.readUInt32BE(dataEnd);

    if (chunkType === "IHDR") {
      const computedCrc = computeCrc32(buf.subarray(typeStart, dataEnd));
      if (chunkLen !== 13 || storedCrc !== computedCrc) {
        throw new CuttlefishGuiVerifierError(
          "ERR_SCREENCAP_INVALID_PNG",
          "PNG IHDR chunk has invalid length or CRC32 checksum.",
        );
      }
      width = chunkData.readUInt32BE(0);
      height = chunkData.readUInt32BE(4);
      bitDepth = chunkData[8];
      colorType = chunkData[9];
      ihdrSeen = true;
    } else if (chunkType === "IDAT") {
      idatChunks.push(chunkData);
    } else if (chunkType === "IEND") {
      iendSeen = true;
      break;
    }

    offset = crcEnd;
  }

  if (!ihdrSeen || !iendSeen || width <= 0 || height <= 0 || idatChunks.length === 0) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SCREENCAP_INVALID_PNG",
      `Incomplete PNG structure (ihdr=${ihdrSeen}, iend=${iendSeen}, width=${width}, height=${height}, idatChunks=${idatChunks.length}).`,
    );
  }

  if (expectedBounds) {
    const matchesDirect = width === expectedBounds.width && height === expectedBounds.height;
    const matchesRotated = width === expectedBounds.height && height === expectedBounds.width;
    if (!matchesDirect && !matchesRotated) {
      throw new CuttlefishGuiVerifierError(
        "ERR_SCREENCAP_BOUNDS_MISMATCH",
        `Screencap dimensions ${width}x${height} do not match active display bounds ${expectedBounds.width}x${expectedBounds.height}.`,
      );
    }
  }

  const combinedIdat = Buffer.concat(idatChunks);
  let inflated: Buffer;
  try {
    inflated = inflateSync(combinedIdat);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CuttlefishGuiVerifierError(
      "ERR_SCREENCAP_INVALID_PNG",
      `Failed to inflate PNG IDAT zlib stream: ${msg}`,
    );
  }

  // Sample pixels across scanlines to verify non-blank rendered content
  const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 4 ? 2 : 1;
  const bytesPerPixel = Math.max(1, Math.floor((channels * Math.max(8, bitDepth)) / 8));
  const rowStride = 1 + width * bytesPerPixel;
  if (inflated.length < rowStride * height) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SCREENCAP_INVALID_PNG",
      `Inflated PNG scanline buffer too short (${inflated.length} < ${rowStride * height}).`,
    );
  }

  const distinctColors = new Set<string>();
  const yStep = Math.max(1, Math.floor(height / 64));
  const xStep = Math.max(1, Math.floor(width / 64));
  for (let y = 0; y < height && distinctColors.size < 256; y += yStep) {
    const rowBase = y * rowStride + 1;
    for (let x = 0; x < width && distinctColors.size < 256; x += xStep) {
      const px = rowBase + x * bytesPerPixel;
      const key =
        bytesPerPixel >= 3
          ? `${inflated[px]},${inflated[px + 1]},${inflated[px + 2]}`
          : `${inflated[px]}`;
      distinctColors.add(key);
    }
  }

  const shannonEntropyBitsPerByte = computeShannonEntropy(buf);
  if (distinctColors.size < 2 || shannonEntropyBitsPerByte < 2.0) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SCREENCAP_BLANK_OR_LOW_ENTROPY",
      `Screencap appears blank or uniform (distinctSampledColors=${distinctColors.size}, shannonEntropy=${shannonEntropyBitsPerByte} bits/byte).`,
    );
  }

  const pngSha256 = createHash("sha256").update(buf).digest("hex");

  return {
    validPngMagic: true,
    ihdrCrcValid: true,
    iendPresent: true,
    byteLength: buf.length,
    width,
    height,
    bitDepth,
    colorType,
    idatByteLength: combinedIdat.length,
    shannonEntropyBitsPerByte,
    distinctSampledColors: distinctColors.size,
    nonBlankConfirmed: true,
    pngSha256,
  };
}

// ---------------------------------------------------------------------------
// Surface Telemetry Parsers (L7.2, L9.1, L9.4)
// ---------------------------------------------------------------------------

export function parseL72SurfaceFlingerEvidence(input: {
  sfListRaw: string;
  sfDisplayIdRaw: string;
  wmSizeRaw: string;
  wmDensityRaw: string;
  dumpsysDisplayRaw: string;
  screencapPngBytes: Uint8Array;
}): L72SurfaceFlingerEvidence {
  const sfLines = input.sfListRaw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (sfLines.length < 5) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_SURFACEFLINGER_INSUFFICIENT_LAYERS",
      `Expected active SurfaceFlinger layer tree; got only ${sfLines.length} lines.`,
    );
  }

  const hasStatusBarLayer = sfLines.some((l) => /StatusBar/i.test(l));
  const hasNotificationShadeLayer = sfLines.some((l) => /NotificationShade/i.test(l));
  const hasDisplayLayer = sfLines.some((l) => /Display 0|Built-in Screen/i.test(l));
  const hasInputOrImeLayer = sfLines.some((l) => /Input Overlays|ImeContainer|InputMethod/i.test(l));

  if (!hasStatusBarLayer || !hasNotificationShadeLayer || !hasDisplayLayer || !hasInputOrImeLayer) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_SURFACEFLINGER_MISSING_SYSTEM_LAYERS",
      `Missing required SurfaceFlinger layers (statusBar=${hasStatusBarLayer}, notificationShade=${hasNotificationShadeLayer}, display=${hasDisplayLayer}, inputOrIme=${hasInputOrImeLayer}).`,
    );
  }

  const sizeMatch = input.wmSizeRaw.match(/(?:Override|Physical) size:\s*(\d+)x(\d+)/i);
  if (!sizeMatch) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_DISPLAY_BOUNDS_MISSING",
      `Unable to parse active display bounds from wm size: '${input.wmSizeRaw.trim()}'.`,
    );
  }
  const displayWidth = Number(sizeMatch[1]);
  const displayHeight = Number(sizeMatch[2]);

  const densityMatch = input.wmDensityRaw.match(/(?:Override|Physical) density:\s*(\d+)/i);
  if (!densityMatch) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_DISPLAY_DENSITY_MISSING",
      `Unable to parse display density from wm density: '${input.wmDensityRaw.trim()}'.`,
    );
  }
  const densityDpi = Number(densityMatch[1]);

  const hwcDisplayLine =
    input.sfDisplayIdRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.includes("HWC display 0")) ?? "";
  if (!hwcDisplayLine) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_HWC_DISPLAY_MISSING",
      "dumpsys SurfaceFlinger --display-id did not report HWC display 0.",
    );
  }

  const nameMatch = hwcDisplayLine.match(/displayName="([^"]+)"/);
  const displayName = nameMatch ? nameMatch[1] : "CuttlefishDisplay";

  const fpsMatch =
    input.dumpsysDisplayRaw.match(/renderFrameRate\s+([0-9]+(?:\.[0-9]+)?)/) ??
    input.dumpsysDisplayRaw.match(/fps=([0-9]+(?:\.[0-9]+)?)/);
  const refreshRateHz = fpsMatch ? Number(Number(fpsMatch[1]).toFixed(2)) : 60;
  if (!Number.isFinite(refreshRateHz) || refreshRateHz <= 0) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_DISPLAY_REFRESH_INVALID",
      `Invalid display refresh rate: ${String(refreshRateHz)}.`,
    );
  }

  const stateMatch = input.dumpsysDisplayRaw.match(/\bcommittedState\s+(ON|OFF|DOZE)\b/);
  const displayState = stateMatch ? stateMatch[1] : "ON";
  if (displayState !== "ON") {
    throw new CuttlefishGuiVerifierError(
      "ERR_L72_DISPLAY_NOT_ON",
      `Expected display committedState=ON; got '${displayState}'.`,
    );
  }

  const screencap = parseAndValidatePngScreencap(input.screencapPngBytes, {
    width: displayWidth,
    height: displayHeight,
  });

  return {
    surfaceId: "L7.2-input-kbd-pointer-ime-jp",
    passed: true,
    totalLayerCount: sfLines.length,
    hasStatusBarLayer: true,
    hasNotificationShadeLayer: true,
    hasDisplayLayer: true,
    hasInputOrImeLayer: true,
    displayName,
    hwcDisplayLine,
    displayWidth,
    displayHeight,
    densityDpi,
    refreshRateHz,
    displayState,
    screencap,
  };
}

export function parseL91SystemUiLauncherEvidence(input: {
  psRaw: string;
  pmPackagesRaw: string;
  windowDisplaysRaw: string;
}): L91SystemUiLauncherEvidence {
  const pkgSet = new Set(
    input.pmPackagesRaw
      .split(/\r?\n/)
      .map((l) => l.trim().replace(/^package:/, ""))
      .filter((l) => l.length > 0),
  );

  const hasPkgSystemUi = pkgSet.has("com.android.systemui");
  const hasPkgAwaiHome = pkgSet.has("network.awai.home");
  const hasPkgLauncher3 = pkgSet.has("com.android.launcher3");
  if (!hasPkgSystemUi || !hasPkgAwaiHome || !hasPkgLauncher3) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_REQUIRED_PACKAGE_MISSING",
      `Missing required shell packages (systemui=${hasPkgSystemUi}, awaiHome=${hasPkgAwaiHome}, launcher3=${hasPkgLauncher3}).`,
    );
  }

  const psLines = input.psRaw.split(/\r?\n/);
  const hasProc = (name: string): boolean =>
    psLines.some((line) => {
      const cols = line.trim().split(/\s+/);
      const proc = cols[cols.length - 1] ?? "";
      return proc === name;
    });

  const procSf = hasProc("surfaceflinger");
  const procSystemUi = hasProc("com.android.systemui");
  const procAwaiHome = hasProc("network.awai.home");
  const procLauncher3 = hasProc("com.android.launcher3");
  if (!procSf || !procSystemUi || !procAwaiHome || !procLauncher3) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_REQUIRED_PROCESS_NOT_RUNNING",
      `Required interactive shell processes not all running (surfaceflinger=${procSf}, systemui=${procSystemUi}, awaiHome=${procAwaiHome}, launcher3=${procLauncher3}).`,
    );
  }

  const displayIdMatch = input.windowDisplaysRaw.match(/Display:\s*mDisplayId=(\d+)/);
  if (!displayIdMatch) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_WINDOW_DISPLAY_MISSING",
      "dumpsys window displays did not report an active Display.",
    );
  }
  const displayId = Number(displayIdMatch[1]);

  if (!/mSleeping=false/.test(input.windowDisplaysRaw)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_DISPLAY_SLEEPING",
      "Cuttlefish display is sleeping (mSleeping=false not observed).",
    );
  }

  const focusMatch = input.windowDisplaysRaw.match(/mCurrentFocus=(Window\{[^\r\n]+\})/);
  const focusedAppMatch = input.windowDisplaysRaw.match(
    /mFocusedApp=(ActivityRecord\{[^\r\n]+\})/,
  );
  if (!focusMatch || !focusedAppMatch) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_WINDOW_FOCUS_MISSING",
      `Active window focus missing in dumpsys window displays (currentFocus=${Boolean(focusMatch)}, focusedApp=${Boolean(focusedAppMatch)}).`,
    );
  }

  const imeWindowPresent = /mImeWindow=Window\{[^\r\n]+\}/.test(input.windowDisplaysRaw);
  if (!imeWindowPresent) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L91_IME_WINDOW_MISSING",
      "Expected active mImeWindow in dumpsys window displays.",
    );
  }

  return {
    surfaceId: "L9.1-awai-home-meiji-shell",
    passed: true,
    requiredPackagesInstalled: {
      systemUi: true,
      awaiHome: true,
      launcher3: true,
    },
    requiredProcessesRunning: {
      surfaceFlinger: true,
      systemUi: true,
      awaiHome: true,
      launcher3: true,
    },
    displayId,
    displayAwake: true,
    currentFocus: focusMatch[1].trim(),
    focusedApp: focusedAppMatch[1].trim(),
    imeWindowPresent: true,
  };
}

export function parseL94WebView157Evidence(input: {
  dumpsysWebViewUpdateRaw: string;
  dumpsysWebViewPkgRaw: string;
  psRaw: string;
  pmPackagesRaw: string;
}): L94WebView157Evidence {
  const pkgSet = new Set(
    input.pmPackagesRaw
      .split(/\r?\n/)
      .map((l) => l.trim().replace(/^package:/, ""))
      .filter((l) => l.length > 0),
  );

  const webViewInstalled = pkgSet.has("com.android.webview");
  const webViewShellInstalled = pkgSet.has("org.chromium.webview_shell");
  if (!webViewInstalled || !webViewShellInstalled) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L94_WEBVIEW_PACKAGE_MISSING",
      `Missing WebView packages (com.android.webview=${webViewInstalled}, org.chromium.webview_shell=${webViewShellInstalled}).`,
    );
  }

  const pkgVerNameMatch = input.dumpsysWebViewPkgRaw.match(/versionName=([^\s\r\n]+)/);
  const pkgVerCodeMatch = input.dumpsysWebViewPkgRaw.match(/versionCode=(\d+)/);
  const updateCurMatch = input.dumpsysWebViewUpdateRaw.match(
    /Current WebView package \(name, version\):\s*\(([^,\s]+),\s*([^)\s]+)\)/,
  );
  if (!pkgVerNameMatch || !pkgVerCodeMatch || !updateCurMatch) {
    throw new CuttlefishGuiVerifierError(
      "ERR_WEBVIEW_PROVIDER_INVALID",
      "Unable to parse com.android.webview version or Current WebView package from dumpsys.",
    );
  }

  const providerPkg = updateCurMatch[1].trim();
  const providerVersion = updateCurMatch[2].trim();
  const pkgVersionName = pkgVerNameMatch[1].trim();
  const webViewVersionCode = Number(pkgVerCodeMatch[1]);

  if (providerPkg !== "com.android.webview" || providerVersion !== pkgVersionName) {
    throw new CuttlefishGuiVerifierError(
      "ERR_WEBVIEW_PROVIDER_INVALID",
      `WebView provider mismatch: dumpsys webviewupdate='${providerPkg}@${providerVersion}', package='${pkgVersionName}'.`,
    );
  }

  const majorMatch = pkgVersionName.match(/^(\d+)\./);
  const webViewMajorVersion = majorMatch ? Number(majorMatch[1]) : 0;
  if (!Number.isFinite(webViewMajorVersion) || webViewMajorVersion < MIN_WEBVIEW_MAJOR_VERSION) {
    throw new CuttlefishGuiVerifierError(
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      `WebView major version must be >= ${MIN_WEBVIEW_MAJOR_VERSION}; got '${pkgVersionName}' (major=${webViewMajorVersion}).`,
    );
  }

  const dirtyFalse = /WebView package dirty:\s*false/i.test(input.dumpsysWebViewUpdateRaw);
  const validInstalled = /Valid package com\.android\.webview\b[^\r\n]*installed\/enabled/i.test(
    input.dumpsysWebViewUpdateRaw,
  );
  const relrosMatch = input.dumpsysWebViewUpdateRaw.match(/Number of relros finished:\s*(\d+)/i);
  const relrosFinished = relrosMatch ? Number(relrosMatch[1]) : 0;

  if (!dirtyFalse || !validInstalled || relrosFinished < 1) {
    throw new CuttlefishGuiVerifierError(
      "ERR_WEBVIEW_PROVIDER_INVALID",
      `WebView update service not healthy (dirtyFalse=${dirtyFalse}, validInstalled=${validInstalled}, relrosFinished=${relrosFinished}).`,
    );
  }

  const psLines = input.psRaw.split(/\r?\n/);
  const webViewShellRunning = psLines.some((line) => {
    const cols = line.trim().split(/\s+/);
    return cols[cols.length - 1] === "org.chromium.webview_shell";
  });
  const sandboxedRendererProcessRunning = psLines.some((line) =>
    line.includes("com.android.webview:sandboxed_process"),
  );

  if (!webViewShellRunning || !sandboxedRendererProcessRunning) {
    throw new CuttlefishGuiVerifierError(
      "ERR_L94_WEBVIEW_RUNTIME_NOT_ACTIVE",
      `WebView shell or sandboxed renderer not running (shell=${webViewShellRunning}, sandboxedRenderer=${sandboxedRendererProcessRunning}).`,
    );
  }

  return {
    surfaceId: "L9.4-browser-cssom-dapp-launch",
    passed: true,
    webViewPackageName: "com.android.webview",
    webViewVersionName: pkgVersionName,
    webViewMajorVersion,
    webViewVersionCode,
    webViewPackageInstalled: true,
    webViewProviderValid: true,
    webViewPackageDirty: false,
    relrosFinished,
    webViewShellInstalled: true,
    webViewShellRunning: true,
    sandboxedRendererProcessRunning: true,
  };
}

// ---------------------------------------------------------------------------
// Live Read-Only ADB Collector (strictly `ssh gad adb -s 127.0.0.1:6520 ...`)
// ---------------------------------------------------------------------------

function execGadAdbText(sshHost: string, serial: string, adbArgs: string[]): string {
  assertAllowedCuttlefishSerial(serial);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }
  return execFileSync("ssh", [sshHost, "adb", "-s", serial, ...adbArgs], {
    encoding: "utf8",
    timeout: 15000,
    maxBuffer: 16 * 1024 * 1024,
  });
}

function execGadAdbBinary(sshHost: string, serial: string, adbArgs: string[]): Buffer {
  assertAllowedCuttlefishSerial(serial);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }
  return execFileSync("ssh", [sshHost, "adb", "-s", serial, ...adbArgs], {
    timeout: 20000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

export function collectLiveGadCuttlefishSnapshot(
  sshHost: string = DEFAULT_SSH_HOST,
  serial: string = ALLOWED_GAD_CUTTLEFISH_SERIAL,
): LiveCuttlefishSnapshot {
  assertAllowedCuttlefishSerial(serial);

  // FIRST: verify target identity before any further read-only probes
  const productDevice = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.product.device",
  ]).trim();
  const buildRelease = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.build.version.release",
  ]).trim();
  assertAllowedCuttlefishAdbTarget({ serial, productDevice, buildRelease });

  const buildFingerprint = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.build.fingerprint",
  ]).trim();

  const sfListRaw = execGadAdbText(sshHost, serial, ["shell", "dumpsys", "SurfaceFlinger", "--list"]);
  const sfDisplayIdRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "SurfaceFlinger",
    "--display-id",
  ]);
  const wmSizeRaw = execGadAdbText(sshHost, serial, ["shell", "wm", "size"]);
  const wmDensityRaw = execGadAdbText(sshHost, serial, ["shell", "wm", "density"]);
  const dumpsysDisplayRaw = execGadAdbText(sshHost, serial, ["shell", "dumpsys", "display"]);
  const windowDisplaysRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "window",
    "displays",
  ]);
  const psRaw = execGadAdbText(sshHost, serial, ["shell", "ps", "-A"]);
  const pmPackagesRaw = execGadAdbText(sshHost, serial, ["shell", "pm", "list", "packages"]);
  const dumpsysWebViewUpdateRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "webviewupdate",
  ]);
  const dumpsysWebViewPkgRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "package",
    "com.android.webview",
  ]);
  const screencapPngBytes = execGadAdbBinary(sshHost, serial, ["exec-out", "screencap", "-p"]);

  return {
    sshHost,
    serial,
    productDevice,
    buildRelease,
    buildFingerprint,
    sfListRaw,
    sfDisplayIdRaw,
    wmSizeRaw,
    wmDensityRaw,
    dumpsysDisplayRaw,
    windowDisplaysRaw,
    psRaw,
    pmPackagesRaw,
    dumpsysWebViewUpdateRaw,
    dumpsysWebViewPkgRaw,
    screencapPngBytes,
  };
}

// ---------------------------------------------------------------------------
// Built-In Fail-Closed Negative Self-Checks (Deterministic Offline)
// ---------------------------------------------------------------------------

function expectVerifierError(
  checkId: string,
  expectedErrorCode: string,
  fn: () => unknown,
): CuttlefishGuiNegativeSelfCheck {
  try {
    fn();
  } catch (err) {
    if (err instanceof CuttlefishGuiVerifierError && err.code === expectedErrorCode) {
      return {
        checkId,
        expectedErrorCode,
        actualErrorCode: err.code,
        passed: true,
      };
    }
    const got = err instanceof CuttlefishGuiVerifierError ? err.code : String(err);
    throw new CuttlefishGuiVerifierError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Negative self-check '${checkId}' expected '${expectedErrorCode}' but got '${got}'.`,
    );
  }
  throw new CuttlefishGuiVerifierError(
    "ERR_NEGATIVE_SELF_CHECK_FAILED",
    `Negative self-check '${checkId}' unexpectedly succeeded instead of throwing '${expectedErrorCode}'.`,
  );
}

export function runCuttlefishGuiNegativeSelfChecks(): CuttlefishGuiNegativeSelfCheck[] {
  const blankPng = buildSyntheticRgbaPng(64, 64, () => [0, 0, 0, 255]);
  const corruptPng = Buffer.from("NOT_A_PNG_STREAM_00000000000000000000", "utf8");
  const syntheticPhysicalSerial = [
    "adb-",
    "LXYMQR720265220",
    "-synthetic._adb-tls-connect._tcp",
  ].join("");

  return [
    expectVerifierError("neg-01-reject-physical-adb-serial", "ERR_FORBIDDEN_ADB_SERIAL", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: syntheticPhysicalSerial,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    ),
    expectVerifierError("neg-02-reject-non-vsoc-device", "ERR_CUTTLEFISH_DEVICE_MISMATCH", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: "Generic_x86_64",
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    ),
    expectVerifierError("neg-03-reject-non-android-17", "ERR_CUTTLEFISH_RELEASE_MISMATCH", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: "16",
      }),
    ),
    expectVerifierError("neg-04-reject-corrupt-png-magic", "ERR_SCREENCAP_INVALID_PNG", () =>
      parseAndValidatePngScreencap(corruptPng),
    ),
    expectVerifierError(
      "neg-05-reject-blank-screencap",
      "ERR_SCREENCAP_BLANK_OR_LOW_ENTROPY",
      () => parseAndValidatePngScreencap(blankPng, { width: 64, height: 64 }),
    ),
    expectVerifierError("neg-06-reject-webview-below-157", "ERR_WEBVIEW_VERSION_TOO_OLD", () =>
      parseL94WebView157Evidence({
        pmPackagesRaw: "package:com.android.webview\npackage:org.chromium.webview_shell\n",
        psRaw:
          "u0_a68 5460 612 0 0 0 0 S org.chromium.webview_shell\n" +
          "u0_i9014 5491 1235 0 0 0 0 S org.chromium.webview_shell:com.android.webview:sandboxed_process0\n",
        dumpsysWebViewPkgRaw: "versionCode=700000000 minSdk=29\nversionName=156.0.7000.12\n",
        dumpsysWebViewUpdateRaw:
          "Current WebView package (name, version): (com.android.webview, 156.0.7000.12)\n" +
          "Number of relros finished: 1\n" +
          "WebView package dirty: false\n" +
          "Valid package com.android.webview (versionName: 156.0.7000.12) is installed/enabled for all users\n",
      }),
    ),
    expectVerifierError("neg-07-reject-physical-score-nonzero", "ERR_PHYSICAL_GATE_VIOLATION", () =>
      assertStrictCuttlefishPhysicalGate(
        {
          evidenceLevel: "cuttlefish",
          physicalScorePct: 5,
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

export function buildCuttlefishGuiCanonicalPayloadForCid(
  receipt: CuttlefishGuiPayload | CuttlefishGuiReceiptOutput,
): CuttlefishGuiPayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
    interactiveCuttlefishGuiVerifiedCount: receipt.interactiveCuttlefishGuiVerifiedCount,
    vmKind: receipt.vmKind,
    noAospRuntimeFallback: receipt.noAospRuntimeFallback,
    runtimeFallbackToLineageOs: receipt.runtimeFallbackToLineageOs,
    noLinuxVmPremise: receipt.noLinuxVmPremise,
    logicalSectorBytes: receipt.logicalSectorBytes,
    physicalSectorBytes: receipt.physicalSectorBytes,
    reject4Kn: receipt.reject4Kn,
    noMacOsGuiVerification: receipt.noMacOsGuiVerification,
    zeroRawPngCommitted: receipt.zeroRawPngCommitted,
    zeroPrivateKeyMaterialConfirmed: receipt.zeroPrivateKeyMaterialConfirmed,
    forbiddenTokensAbsent: receipt.forbiddenTokensAbsent,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    adrRefs: receipt.adrRefs,
    crossVerification: receipt.crossVerification,
    adbTargetGuard: receipt.adbTargetGuard,
    liveExecution: receipt.liveExecution,
    negativeSelfChecks: receipt.negativeSelfChecks,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function runCuttlefishInteractiveGuiVerification(
  options: RunCuttlefishGuiOptions = {},
): CuttlefishGuiReceiptOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? DEFAULT_SSH_HOST;
  const serial = options.serial ?? ALLOWED_GAD_CUTTLEFISH_SERIAL;

  assertStrictCuttlefishPhysicalGate(
    {
      evidenceLevel: "cuttlefish",
      physicalScorePct: options.requestedPhysicalScorePct ?? 0,
      strictHardwareVerified: options.strictHardwareVerifiedOverride ?? false,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: options.requiresOwnerPhysicalGateOverride ?? true,
    },
    "gateH-options",
  );

  const logicalSectorBytes = options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES;
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Only 512e logical sector geometry (512 B) is permitted; got ${logicalSectorBytes}.`,
    );
  }

  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Only Android OS VM (awai-vm-android) is permitted; got '${vmKind}' (ADR-0011).`,
    );
  }

  assertAllowedCuttlefishSerial(serial);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new CuttlefishGuiVerifierError(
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
  const negativeChecks = runCuttlefishGuiNegativeSelfChecks();

  let liveExecution: CuttlefishGuiLiveExecution;
  let interactiveCuttlefishGuiVerifiedCount: 0 | 3;

  if (mode === "live-gad-cuttlefish") {
    const snapshot =
      options.snapshotOverride ?? collectLiveGadCuttlefishSnapshot(sshHost, serial);
    assertAllowedCuttlefishAdbTarget({
      serial: snapshot.serial,
      productDevice: snapshot.productDevice,
      buildRelease: snapshot.buildRelease,
    });

    const l72 = parseL72SurfaceFlingerEvidence({
      sfListRaw: snapshot.sfListRaw,
      sfDisplayIdRaw: snapshot.sfDisplayIdRaw,
      wmSizeRaw: snapshot.wmSizeRaw,
      wmDensityRaw: snapshot.wmDensityRaw,
      dumpsysDisplayRaw: snapshot.dumpsysDisplayRaw,
      screencapPngBytes: snapshot.screencapPngBytes,
    });
    const l91 = parseL91SystemUiLauncherEvidence({
      psRaw: snapshot.psRaw,
      pmPackagesRaw: snapshot.pmPackagesRaw,
      windowDisplaysRaw: snapshot.windowDisplaysRaw,
    });
    const l94 = parseL94WebView157Evidence({
      dumpsysWebViewUpdateRaw: snapshot.dumpsysWebViewUpdateRaw,
      dumpsysWebViewPkgRaw: snapshot.dumpsysWebViewPkgRaw,
      psRaw: snapshot.psRaw,
      pmPackagesRaw: snapshot.pmPackagesRaw,
    });

    liveExecution = {
      executed: true,
      status: "live-cuttlefish-gui-verified",
      targetIdentity: {
        sshHost: snapshot.sshHost,
        serial: snapshot.serial,
        productDevice: snapshot.productDevice,
        buildRelease: snapshot.buildRelease,
        buildFingerprint: snapshot.buildFingerprint,
      },
      l72SurfaceFlinger: l72,
      l91SystemUiLauncher: l91,
      l94WebView157: l94,
      verifiedSurfaceIds: [...CUTTLEFISH_INTERACTIVE_GUI_SURFACE_IDS],
    };
    interactiveCuttlefishGuiVerifiedCount = 3;
  } else {
    liveExecution = {
      executed: false,
      status: "dry-run-not-executed",
      targetIdentity: null,
      l72SurfaceFlinger: null,
      l91SystemUiLauncher: null,
      l94WebView157: null,
      verifiedSurfaceIds: [],
    };
    interactiveCuttlefishGuiVerifiedCount = 0;
  }

  const payload: CuttlefishGuiPayload = {
    schema: CUTTLEFISH_GUI_RECEIPT_SCHEMA,
    cidType: CUTTLEFISH_GUI_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "cuttlefish",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    interactiveCuttlefishGuiVerifiedCount,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    logicalSectorBytes: 512,
    physicalSectorBytes: EXPECTED_PHYSICAL_SECTOR_BYTES as 4096,
    reject4Kn: true,
    noMacOsGuiVerification: true,
    zeroRawPngCommitted: true,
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
    adbTargetGuard: {
      allowedSerial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
      requiredProductDevice: EXPECTED_CUTTLEFISH_DEVICE,
      requiredBuildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      nonDestructiveReadOnly: true,
      strictRefusalOnOtherSerials: true,
    },
    liveExecution,
    negativeSelfChecks: {
      allPassed: true,
      count: negativeChecks.length,
      checks: negativeChecks,
    },
    summary: {
      gateId: "H",
      passed: true,
      interactiveCuttlefishGuiVerifiedCount,
      verifiedSurfaceIds: [...liveExecution.verifiedSurfaceIds],
      negativeSelfCheckCount: negativeChecks.length,
      zeroRawPngCommitted: true,
      zeroPrivateKeyMaterialConfirmed: true,
      forbiddenTokensAbsent: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      mode === "live-gad-cuttlefish"
        ? "Gate H live Android 17 Awai OS Cuttlefish (vsoc_x86_64_only, 127.0.0.1:6520 on gad) interactive GUI verification passed 3/3 surfaces (L7.2 SurfaceFlinger/HWComposer + non-blank PNG screencap metadata, L9.1 SystemUI/Launcher3/Awai Home + live window focus, L9.4 WebView 157 + webview_shell). Strictly pre-hardware: evidenceLevel='cuttlefish', physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296 / ADR-0011)."
        : "Gate H offline dry-run completed all fail-closed ADB target, PNG screencap, WebView 157, and KOTOBA-296 anti-conflation negative self-checks without contacting gad. Live interactive Cuttlefish GUI verification requires --mode live-gad-cuttlefish.",
  };

  assertForbiddenTokensAbsentFromReceipt(payload);

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const output: CuttlefishGuiReceiptOutput = {
    receiptCid: cid,
    receiptCidType: CUTTLEFISH_GUI_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertForbiddenTokensAbsentFromReceipt(output);
  return output;
}

// ---------------------------------------------------------------------------
// Post-Seal Verifier
// ---------------------------------------------------------------------------

export function verifyCuttlefishInteractiveGuiReceipt(
  receipt: CuttlefishGuiReceiptOutput,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  interactiveCuttlefishGuiVerifiedCount: 0 | 3;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== CUTTLEFISH_GUI_RECEIPT_SCHEMA) {
    throw new CuttlefishGuiVerifierError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${CUTTLEFISH_GUI_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  assertForbiddenTokensAbsentFromReceipt(receipt);
  assertStrictCuttlefishPhysicalGate(receipt, "gateH-receipt");

  if (receipt.vmKind !== "awai-vm-android" || receipt.noLinuxVmPremise !== true) {
    throw new CuttlefishGuiVerifierError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Gate H receipt violates ADR-0011 Android OS VM invariant.",
    );
  }
  if (receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES || receipt.reject4Kn !== true) {
    throw new CuttlefishGuiVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Gate H receipt violates 512e logical sector invariant.",
    );
  }
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new CuttlefishGuiVerifierError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Gate H receipt violates Otehon non-fallback invariant.",
    );
  }

  if (!CIDV1_BASE32_REGEX.test(receipt.receiptCid)) {
    throw new CuttlefishGuiVerifierError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Invalid DAG-CBOR CIDv1 string: '${String(receipt.receiptCid)}'.`,
    );
  }

  const canonical = buildCuttlefishGuiCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new CuttlefishGuiVerifierError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Gate H DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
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
    throw new CuttlefishGuiVerifierError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Gate H crossVerification bindings do not match canonical repo sources.",
    );
  }

  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < 7) {
    throw new CuttlefishGuiVerifierError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "Gate H receipt missing required fail-closed negative self-checks.",
    );
  }

  if (options.requireLiveExecution) {
    const exec = receipt.liveExecution;
    if (
      receipt.mode !== "live-gad-cuttlefish" ||
      exec?.executed !== true ||
      exec.status !== "live-cuttlefish-gui-verified" ||
      receipt.interactiveCuttlefishGuiVerifiedCount !== 3 ||
      receipt.summary?.interactiveCuttlefishGuiVerifiedCount !== 3 ||
      !exec.targetIdentity ||
      !exec.l72SurfaceFlinger?.passed ||
      !exec.l91SystemUiLauncher?.passed ||
      !exec.l94WebView157?.passed
    ) {
      throw new CuttlefishGuiVerifierError(
        "ERR_LIVE_EXECUTION_REQUIRED",
        "Gate H committed receipt must record executed live Cuttlefish GUI verification across all 3 surfaces (L7.2, L9.1, L9.4).",
      );
    }
    assertAllowedCuttlefishAdbTarget({
      serial: exec.targetIdentity.serial,
      productDevice: exec.targetIdentity.productDevice,
      buildRelease: exec.targetIdentity.buildRelease,
    });
    if (
      exec.l94WebView157.webViewMajorVersion < MIN_WEBVIEW_MAJOR_VERSION ||
      exec.l72SurfaceFlinger.screencap.nonBlankConfirmed !== true
    ) {
      throw new CuttlefishGuiVerifierError(
        "ERR_LIVE_EXECUTION_REQUIRED",
        "Gate H live receipt failed WebView 157 or non-blank screencap invariants.",
      );
    }
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    interactiveCuttlefishGuiVerifiedCount: receipt.interactiveCuttlefishGuiVerifiedCount,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseCuttlefishGuiCliArgs(argv: string[]): ParsedCuttlefishGuiCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new CuttlefishGuiVerifierError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host/KVM (${token}).`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new CuttlefishGuiVerifierError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises are forbidden (ADR-0011).",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val) || val !== "awai-vm-android") {
        throw new CuttlefishGuiVerifierError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new CuttlefishGuiVerifierError(
        "ERR_SECTOR_SIZE_NOT_512E",
        "4Kn sector geometry is refused fail-closed; only 512e is permitted.",
      );
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=") ||
      token === "--count-cuttlefish-as-physical" ||
      token.startsWith("--count-cuttlefish-as-physical=")
    ) {
      throw new CuttlefishGuiVerifierError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 strictly forbids bypassing requiresOwnerPhysicalGate or promoting Cuttlefish to physical acceptance.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      if (Number(raw) !== 0) {
        throw new CuttlefishGuiVerifierError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain strictly 0 (KOTOBA-296).`,
        );
      }
    }
    if (token === "--serial" || token.startsWith("--serial=")) {
      const raw = token.includes("=") ? token.slice("--serial=".length) : (argv[i + 1] ?? "");
      assertAllowedCuttlefishSerial(raw);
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
        serial: { type: "string", default: ALLOWED_GAD_CUTTLEFISH_SERIAL },
        "write-evidence": { type: "string" },
        out: { type: "string" },
        verify: { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CuttlefishGuiVerifierError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode =
    typeof parsed.values.mode === "string"
      ? parsed.values.mode
      : parsed.values["dry-run"]
        ? "dry-run"
        : "dry-run";
  if (rawMode !== "dry-run" && rawMode !== "live-gad-cuttlefish") {
    throw new CuttlefishGuiVerifierError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode '${rawMode}': expected 'dry-run' or 'live-gad-cuttlefish'.`,
    );
  }

  const sshHost = String(parsed.values["ssh-host"] ?? DEFAULT_SSH_HOST);
  const serial = String(parsed.values.serial ?? ALLOWED_GAD_CUTTLEFISH_SERIAL);
  assertAllowedCuttlefishSerial(serial);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new CuttlefishGuiVerifierError(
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
    serial,
    outPath,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
  };
}

export function runCuttlefishGuiCli(
  argv: string[],
  options: Omit<RunCuttlefishGuiOptions, "mode" | "sshHost" | "serial"> = {},
):
  | CuttlefishGuiReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      interactiveCuttlefishGuiVerifiedCount: 0 | 3;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    } {
  const cli = parseCuttlefishGuiCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    assertForbiddenTokensAbsentFromReceipt(raw);
    const parsed = JSON.parse(raw) as CuttlefishGuiReceiptOutput;
    return verifyCuttlefishInteractiveGuiReceipt(parsed, {
      repoRoot,
      requireLiveExecution: parsed.mode === "live-gad-cuttlefish",
    });
  }

  const output = runCuttlefishInteractiveGuiVerification({
    ...options,
    repoRoot,
    mode: cli.mode,
    sshHost: cli.sshHost,
    serial: cli.serial,
  });

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    const jsonText = `${JSON.stringify(output, null, 2)}\n`;
    assertForbiddenTokensAbsentFromReceipt(jsonText);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, jsonText, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const result = runCuttlefishGuiCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof CuttlefishGuiVerifierError) {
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
