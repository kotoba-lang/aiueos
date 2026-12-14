import {
  createHash,
  createPrivateKey,
  createPublicKey,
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
import {
  PHYSICAL_ONLY_SURFACE_IDS,
  REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS,
} from "./verify-lineageos24-gap-surfaces.mts";

// ---------------------------------------------------------------------------
// Constants, Surface Classifications & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const UI_SHELL_CONTRACTS_RECEIPT_SCHEMA =
  "aiueos.7735hs-ui-shell-contracts-receipt.v1" as const;
export const UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-ui-shell-contracts-receipt" as const;

export const UI_SHELL_HEADLESS_SURFACE_IDS = [
  "L7.2-input-kbd-pointer-ime-jp",
  "L9.1-awai-home-meiji-shell",
  "L9.4-browser-cssom-dapp-launch",
] as const;

export type UiShellHeadlessSurfaceId = (typeof UI_SHELL_HEADLESS_SURFACE_IDS)[number];

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];
const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

// Linux evdev event types & codes
export const EV_SYN = 0x00;
export const EV_KEY = 0x01;
export const EV_REL = 0x02;
export const EV_ABS = 0x03;
export const EV_MSC = 0x04;

export const SYN_REPORT = 0x00;
export const REL_X = 0x00;
export const REL_Y = 0x01;
export const REL_HWHEEL = 0x06;
export const REL_WHEEL = 0x08;

export const ABS_MT_SLOT = 0x2f;
export const ABS_MT_POSITION_X = 0x35;
export const ABS_MT_POSITION_Y = 0x36;
export const ABS_MT_TRACKING_ID = 0x39;

export const MAX_EVDEV_EVENTS_PER_FRAME = 256;
export const MAX_EVDEV_REL_DELTA = 32767;
export const MAX_TOUCHPAD_SLOTS = 10;
export const MAX_IME_PREEDIT_BYTES = 1024;
export const MAX_IME_CANDIDATES = 64;
export const MAX_DOCK_PIN_ITEMS = 16;
export const MAX_MEDIA_WIDTH = 7680;
export const MAX_MEDIA_HEIGHT = 4320;
export const MAX_MEDIA_FRAME_BYTES = 8 * 1024 * 1024;
export const MAX_OPUS_SAMPLE_RATE = 48000;

export class UiShellContractsVerifierError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "UiShellContractsVerifierError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Interfaces & Types (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export interface DeterministicUiShellSigner {
  readonly keyId: string;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly spkiDer: Buffer;
  readonly spkiSha256: string;
  readonly fingerprint: string;
}

export interface UiShellVectorCheckResult {
  checkId: string;
  kind: "positive" | "negative";
  expectedDecision: "admit" | "refuse";
  actualDecision: "admit" | "refuse";
  passed: boolean;
  errorCode: string | null;
  detail: string;
}

export interface UiShellSurfaceContractResult {
  surfaceId: UiShellHeadlessSurfaceId;
  layer: "L7" | "L9";
  mappedScorecardRows: string[];
  contractFamily: string;
  passed: boolean;
  headlessProtocolContractVerified: true;
  interactiveCuttlefishGuiVerified: false;
  gapVerifierChecksPassed: true;
  promotesToImplementedInOracleOrQemu: false;
  positiveCount: number;
  negativeCount: number;
  passedCount: number;
  totalCount: number;
  artifactDigests: Record<string, string>;
  checks: UiShellVectorCheckResult[];
  countsTowardPhysicalP5Score: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface UiShellContractsPayload {
  schema: typeof UI_SHELL_CONTRACTS_RECEIPT_SCHEMA;
  cidType: typeof UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE;
  mode: "dry-run" | "seal";
  evidenceLevel: "headless-protocol-contract";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  interactiveCuttlefishGuiVerified: false;
  promotesToImplementedInOracleOrQemu: false;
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
  verifiedHeadlessSurfaceIds: string[];
  preservedRemainingGapSurfaceIds: string[];
  preservedPhysicalOnlySurfaceIds: string[];
  surfaceResults: UiShellSurfaceContractResult[];
  summary: {
    allHeadlessContractsPassed: true;
    headlessProtocolContractVerifiedCount: number;
    interactiveCuttlefishGuiVerifiedCount: 0;
    promotesToImplementedInOracleOrQemu: false;
    preservedRemainingPreHardwareGapCount: number;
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

export interface UiShellContractsReceiptOutput extends UiShellContractsPayload {
  receiptCid: string;
  receiptCidType: typeof UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface RunUiShellContractsOptions {
  repoRoot?: string;
  dryRun?: boolean;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
  claimInteractiveCuttlefishGuiVerified?: boolean;
  promoteToImplementedOverride?: boolean;
}

export interface ParsedUiShellCliArgs {
  dryRun: boolean;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// Low-Level Crypto & Anti-Leak Helpers
// ---------------------------------------------------------------------------

function sha256Bytes(data: Uint8Array): Buffer {
  return createHash("sha256").update(data).digest();
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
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

export function deriveDeterministicUiShellSigner(label: string): DeterministicUiShellSigner {
  const seed = sha256Bytes(Buffer.from(`aiueos-ui-shell-contracts-signer-v1:${label}`, "utf8"));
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
    fingerprint: `ed25519:${spkiSha256.slice(0, 16)}`,
  };
}

const CREDENTIAL_LEAK_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i,
  /cred_card_secret_[a-z0-9_-]+/i,
  /awai_sk_[a-z0-9_-]+/i,
  /credential_card_token=[a-z0-9._-]+/i,
  /x-awai-private-key/i,
  /bearer\s+[a-z0-9._-]{16,}/i,
  /sk-[a-z0-9]{16,}/i,
];

export function assertNoCredentialCardLeak(text: string, context: string): void {
  try {
    assertNoSecretMaterialInReceipt(text);
  } catch (err) {
    throw new UiShellContractsVerifierError(
      "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL",
      `${context}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  for (const pat of CREDENTIAL_LEAK_PATTERNS) {
    if (pat.test(text)) {
      throw new UiShellContractsVerifierError(
        "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL",
        `${context}: ADR-0093 Credential Card secret material detected matching ${pat.source}.`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Surface 1: L7.2-input-kbd-pointer-ime-jp (D1..D6)
//   - Linux evdev/HID keycode & pointer/wheel/touchpad gesture normalizer
//   - Bounded UTF-8 text-editing buffer state machine
//   - Japanese IME composition state machine (preedit -> candidates -> convert -> commit/cancel)
// ---------------------------------------------------------------------------

export interface EvdevInputEvent {
  tvSec: number;
  tvUsec: number;
  type: number;
  code: number;
  value: number;
}

export type KeyboardLayoutId = "us-qwerty" | "jp-jis109" | "dvorak";

export interface NormalizedInputFrame {
  layout: KeyboardLayoutId;
  keyEvents: Array<{ code: number; keyName: string; action: "up" | "down" | "repeat" }>;
  pointerDelta: { dx: number; dy: number; wheelV: number; wheelH: number };
  touchpadGesture: "none" | "two-finger-scroll" | "two-finger-pinch" | "three-finger-swipe";
  activeSlotCount: number;
  frameCount: number;
  rawByteLength: number;
  normalizedDigestSha256: string;
}

const KNOWN_EVDEV_TYPES = new Set<number>([EV_SYN, EV_KEY, EV_REL, EV_ABS, EV_MSC]);

const KEYCODE_MAP_BASE: Readonly<Record<number, string>> = {
  1: "Escape",
  14: "Backspace",
  28: "Enter",
  29: "ControlLeft",
  30: "KeyA",
  31: "KeyS",
  32: "KeyD",
  42: "ShiftLeft",
  49: "KeyN",
  23: "KeyI",
  35: "KeyH",
  24: "KeyO",
  34: "KeyG",
  57: "Space",
  85: "ZenkakuHankaku",
  92: "Henkan",
  93: "KatakanaHiragana",
  94: "Muhenkan",
};

const KEYCODE_MAP_JP_OVERRIDES: Readonly<Record<number, string>> = {
  41: "ZenkakuHankaku",
  89: "IntlRo",
  124: "IntlYen",
};

const KEYCODE_MAP_DVORAK_OVERRIDES: Readonly<Record<number, string>> = {
  31: "KeyO",
  32: "KeyE",
};

export function encodeLinuxInputEvent(ev: EvdevInputEvent): Buffer {
  const buf = Buffer.alloc(24);
  buf.writeBigInt64LE(BigInt(ev.tvSec), 0);
  buf.writeBigInt64LE(BigInt(ev.tvUsec), 8);
  buf.writeUInt16LE(ev.type & 0xffff, 16);
  buf.writeUInt16LE(ev.code & 0xffff, 18);
  buf.writeInt32LE(ev.value | 0, 20);
  return buf;
}

export function decodeLinuxInputEvent(buf: Buffer, offset = 0): EvdevInputEvent {
  if (offset + 24 > buf.length) {
    throw new UiShellContractsVerifierError(
      "ERR_EVDEV_TRUNCATED_EVENT",
      `Linux input_event requires 24 bytes; got ${buf.length - offset}.`,
    );
  }
  return {
    tvSec: Number(buf.readBigInt64LE(offset)),
    tvUsec: Number(buf.readBigInt64LE(offset + 8)),
    type: buf.readUInt16LE(offset + 16),
    code: buf.readUInt16LE(offset + 18),
    value: buf.readInt32LE(offset + 20),
  };
}

export function normalizeEvdevInputStream(
  rawStream: Buffer,
  options: { layout?: KeyboardLayoutId; maxEventsPerFrame?: number } = {},
): NormalizedInputFrame {
  const layout: KeyboardLayoutId = options.layout ?? "jp-jis109";
  const maxEventsPerFrame = options.maxEventsPerFrame ?? MAX_EVDEV_EVENTS_PER_FRAME;
  if (rawStream.length === 0 || rawStream.length % 24 !== 0) {
    throw new UiShellContractsVerifierError(
      "ERR_EVDEV_TRUNCATED_EVENT",
      `Raw evdev stream byte length must be a positive multiple of 24; got ${rawStream.length}.`,
    );
  }

  const totalEvents = rawStream.length / 24;
  let prevTimestampUs = -1n;
  let eventsInCurrentFrame = 0;
  let frameCount = 0;
  let pendingUnflushed = false;

  const keyEvents: NormalizedInputFrame["keyEvents"] = [];
  const pointerDelta = { dx: 0, dy: 0, wheelV: 0, wheelH: 0 };

  let currentSlot = 0;
  const slotState = new Map<
    number,
    { trackingId: number; startX: number | null; startY: number | null; lastX: number | null; lastY: number | null }
  >();
  let peakActiveSlots = 0;

  for (let i = 0; i < totalEvents; i++) {
    const ev = decodeLinuxInputEvent(rawStream, i * 24);
    if (ev.tvSec < 0 || ev.tvUsec < 0 || ev.tvUsec >= 1_000_000) {
      throw new UiShellContractsVerifierError(
        "ERR_EVDEV_INVALID_TIMESTAMP",
        `Invalid evdev timestamp tvSec=${ev.tvSec}, tvUsec=${ev.tvUsec}.`,
      );
    }
    const tsUs = BigInt(ev.tvSec) * 1_000_000n + BigInt(ev.tvUsec);
    if (prevTimestampUs >= 0n && tsUs < prevTimestampUs) {
      throw new UiShellContractsVerifierError(
        "ERR_EVDEV_NON_MONOTONIC_TIMESTAMP",
        `Non-monotonic evdev timestamp detected (${tsUs.toString()} < ${prevTimestampUs.toString()}).`,
      );
    }
    prevTimestampUs = tsUs;

    if (!KNOWN_EVDEV_TYPES.has(ev.type)) {
      throw new UiShellContractsVerifierError(
        "ERR_EVDEV_UNKNOWN_TYPE",
        `Unknown evdev event type 0x${ev.type.toString(16)}.`,
      );
    }

    eventsInCurrentFrame += 1;
    if (eventsInCurrentFrame > maxEventsPerFrame) {
      throw new UiShellContractsVerifierError(
        "ERR_INPUT_EVENT_FLOOD",
        `Bounded evdev frame limit exceeded (${eventsInCurrentFrame} > ${maxEventsPerFrame}); event flood rejected fail-closed.`,
      );
    }

    if (ev.type === EV_SYN) {
      if (ev.code === SYN_REPORT) {
        frameCount += 1;
        eventsInCurrentFrame = 0;
        pendingUnflushed = false;
      }
      continue;
    }

    pendingUnflushed = true;

    if (ev.type === EV_KEY) {
      if (ev.code > 0x2ff) {
        throw new UiShellContractsVerifierError(
          "ERR_EVDEV_KEYCODE_OUT_OF_RANGE",
          `HID/evdev keycode out of range: ${ev.code}.`,
        );
      }
      if (ev.value !== 0 && ev.value !== 1 && ev.value !== 2) {
        throw new UiShellContractsVerifierError(
          "ERR_EVDEV_INVALID_KEY_VALUE",
          `Invalid EV_KEY value ${ev.value}; expected 0 (up), 1 (down), or 2 (repeat).`,
        );
      }
      const keyName =
        (layout === "jp-jis109" ? KEYCODE_MAP_JP_OVERRIDES[ev.code] : undefined) ??
        (layout === "dvorak" ? KEYCODE_MAP_DVORAK_OVERRIDES[ev.code] : undefined) ??
        KEYCODE_MAP_BASE[ev.code] ??
        `KeyCode_${ev.code}`;
      keyEvents.push({
        code: ev.code,
        keyName,
        action: ev.value === 0 ? "up" : ev.value === 1 ? "down" : "repeat",
      });
    } else if (ev.type === EV_REL) {
      if (Math.abs(ev.value) > MAX_EVDEV_REL_DELTA) {
        throw new UiShellContractsVerifierError(
          "ERR_POINTER_DELTA_OUT_OF_BOUNDS",
          `Relative pointer delta ${ev.value} exceeds clamp ${MAX_EVDEV_REL_DELTA}.`,
        );
      }
      if (ev.code === REL_X) pointerDelta.dx += ev.value;
      else if (ev.code === REL_Y) pointerDelta.dy += ev.value;
      else if (ev.code === REL_WHEEL) pointerDelta.wheelV += ev.value;
      else if (ev.code === REL_HWHEEL) pointerDelta.wheelH += ev.value;
    } else if (ev.type === EV_ABS) {
      if (ev.code === ABS_MT_SLOT) {
        if (ev.value < 0 || ev.value >= MAX_TOUCHPAD_SLOTS) {
          throw new UiShellContractsVerifierError(
            "ERR_TOUCHPAD_SLOT_OUT_OF_BOUNDS",
            `Multi-touch slot ${ev.value} outside [0, ${MAX_TOUCHPAD_SLOTS - 1}].`,
          );
        }
        currentSlot = ev.value;
      } else if (ev.code === ABS_MT_TRACKING_ID) {
        if (ev.value >= 0) {
          slotState.set(currentSlot, {
            trackingId: ev.value,
            startX: null,
            startY: null,
            lastX: null,
            lastY: null,
          });
          if (slotState.size > peakActiveSlots) peakActiveSlots = slotState.size;
        } else {
          slotState.delete(currentSlot);
        }
      } else if (ev.code === ABS_MT_POSITION_X || ev.code === ABS_MT_POSITION_Y) {
        const st = slotState.get(currentSlot);
        if (st) {
          if (ev.code === ABS_MT_POSITION_X) {
            if (st.startX === null) st.startX = ev.value;
            st.lastX = ev.value;
          } else {
            if (st.startY === null) st.startY = ev.value;
            st.lastY = ev.value;
          }
        }
      }
    }
  }

  if (pendingUnflushed || frameCount === 0) {
    throw new UiShellContractsVerifierError(
      "ERR_EVDEV_MISSING_SYN_REPORT",
      "evdev input stream must terminate with EV_SYN / SYN_REPORT frame boundary.",
    );
  }

  // Classify deterministic multi-touch gesture
  let touchpadGesture: NormalizedInputFrame["touchpadGesture"] = "none";
  if (peakActiveSlots >= 3) {
    touchpadGesture = "three-finger-swipe";
  } else if (peakActiveSlots === 2) {
    const activeEntries = [...slotState.values()];
    if (
      activeEntries.length === 2 &&
      activeEntries.every((s) => s.startX !== null && s.lastX !== null && s.startY !== null && s.lastY !== null)
    ) {
      const [a, b] = activeEntries;
      const dxA = (a.lastX as number) - (a.startX as number);
      const dxB = (b.lastX as number) - (b.startX as number);
      const dyA = (a.lastY as number) - (a.startY as number);
      const dyB = (b.lastY as number) - (b.startY as number);
      // Opposite movement along X or Y -> pinch; same direction -> scroll
      if (dxA * dxB < 0 || dyA * dyB < 0) {
        touchpadGesture = "two-finger-pinch";
      } else {
        touchpadGesture = "two-finger-scroll";
      }
    } else {
      touchpadGesture = "two-finger-scroll";
    }
  }

  const digest = sha256Hex(
    JSON.stringify({ layout, keyEvents, pointerDelta, touchpadGesture, peakActiveSlots, frameCount }),
  );
  return {
    layout,
    keyEvents,
    pointerDelta,
    touchpadGesture,
    activeSlotCount: peakActiveSlots,
    frameCount,
    rawByteLength: rawStream.length,
    normalizedDigestSha256: digest,
  };
}

/**
 * Strict RFC 3629 UTF-8 byte sequence validator.
 * Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), codepoints > U+10FFFF,
 * invalid continuation bytes, and truncated multi-byte sequences.
 */
export function validateStrictUtf8Bytes(bytes: Uint8Array): string {
  let i = 0;
  const codePoints: number[] = [];
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 <= 0x7f) {
      codePoints.push(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= bytes.length) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Truncated 2-byte UTF-8 sequence at offset ${i}.`,
        );
      }
      const b1 = bytes[i + 1];
      if ((b1 & 0xc0) !== 0x80) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Invalid continuation byte 0x${b1.toString(16)} at offset ${i + 1}.`,
        );
      }
      codePoints.push(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= bytes.length) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Truncated 3-byte UTF-8 sequence at offset ${i}.`,
        );
      }
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Invalid 3-byte UTF-8 continuation bytes at offset ${i}.`,
        );
      }
      if (b0 === 0xe0 && b1 < 0xa0) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Overlong 3-byte UTF-8 sequence at offset ${i}.`,
        );
      }
      if (b0 === 0xed && b1 >= 0xa0) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `UTF-16 surrogate codepoint forbidden in UTF-8 at offset ${i}.`,
        );
      }
      codePoints.push(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= bytes.length) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Truncated 4-byte UTF-8 sequence at offset ${i}.`,
        );
      }
      const b1 = bytes[i + 1];
      const b2 = bytes[i + 2];
      const b3 = bytes[i + 3];
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Invalid 4-byte UTF-8 continuation bytes at offset ${i}.`,
        );
      }
      if (b0 === 0xf0 && b1 < 0x90) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Overlong 4-byte UTF-8 sequence at offset ${i}.`,
        );
      }
      if (b0 === 0xf4 && b1 > 0x8f) {
        throw new UiShellContractsVerifierError(
          "ERR_UTF8_MALFORMED_SEQUENCE",
          `Codepoint > U+10FFFF forbidden in UTF-8 at offset ${i}.`,
        );
      }
      codePoints.push(
        ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f),
      );
      i += 4;
    } else {
      throw new UiShellContractsVerifierError(
        "ERR_UTF8_MALFORMED_SEQUENCE",
        `Invalid leading UTF-8 byte 0x${b0.toString(16)} at offset ${i}.`,
      );
    }
  }
  return String.fromCodePoint(...codePoints);
}

export type TextEditOp =
  | { kind: "insert-utf8"; bytes: Uint8Array }
  | { kind: "delete-backward"; count: number }
  | { kind: "move-cursor"; scalarIndex: number }
  | { kind: "select-range"; startScalar: number; endScalar: number }
  | { kind: "replace-selection"; bytes: Uint8Array }
  | { kind: "undo" }
  | { kind: "redo" };

export interface TextEditVerificationResult {
  finalText: string;
  finalByteLength: number;
  cursorScalarIndex: number;
  undoDepth: number;
  textSha256: string;
}

export function verifyBoundedUtf8TextEditor(
  ops: readonly TextEditOp[],
  maxBytes: number,
): TextEditVerificationResult {
  if (!Number.isInteger(maxBytes) || maxBytes <= 0 || maxBytes > 65536) {
    throw new UiShellContractsVerifierError(
      "ERR_TEXT_BUFFER_INVALID_LIMIT",
      `Invalid bounded UTF-8 buffer limit: ${maxBytes}.`,
    );
  }

  let chars: string[] = [];
  let cursor = 0;
  let selection: { start: number; end: number } | null = null;
  const undoStack: Array<{ chars: string[]; cursor: number }> = [];
  const redoStack: Array<{ chars: string[]; cursor: number }> = [];

  const checkByteLimit = (nextChars: string[]): number => {
    const byteLen = Buffer.byteLength(nextChars.join(""), "utf8");
    if (byteLen > maxBytes) {
      throw new UiShellContractsVerifierError(
        "ERR_TEXT_BUFFER_OVERFLOW",
        `Bounded UTF-8 text buffer overflow: ${byteLen} bytes > limit ${maxBytes}.`,
      );
    }
    return byteLen;
  };

  for (const op of ops) {
    if (op.kind === "insert-utf8") {
      const decoded = validateStrictUtf8Bytes(op.bytes);
      const inserted = [...decoded];
      const next = [...chars.slice(0, cursor), ...inserted, ...chars.slice(cursor)];
      checkByteLimit(next);
      undoStack.push({ chars: [...chars], cursor });
      redoStack.length = 0;
      chars = next;
      cursor += inserted.length;
      selection = null;
    } else if (op.kind === "delete-backward") {
      if (!Number.isInteger(op.count) || op.count < 0 || op.count > cursor) {
        throw new UiShellContractsVerifierError(
          "ERR_TEXT_CURSOR_OUT_OF_BOUNDS",
          `Cannot delete ${op.count} scalars before cursor ${cursor}.`,
        );
      }
      undoStack.push({ chars: [...chars], cursor });
      redoStack.length = 0;
      chars = [...chars.slice(0, cursor - op.count), ...chars.slice(cursor)];
      cursor -= op.count;
      selection = null;
    } else if (op.kind === "move-cursor") {
      if (!Number.isInteger(op.scalarIndex) || op.scalarIndex < 0 || op.scalarIndex > chars.length) {
        throw new UiShellContractsVerifierError(
          "ERR_TEXT_CURSOR_OUT_OF_BOUNDS",
          `Cursor scalar index ${op.scalarIndex} outside [0, ${chars.length}].`,
        );
      }
      cursor = op.scalarIndex;
      selection = null;
    } else if (op.kind === "select-range") {
      if (
        !Number.isInteger(op.startScalar) ||
        !Number.isInteger(op.endScalar) ||
        op.startScalar < 0 ||
        op.endScalar < op.startScalar ||
        op.endScalar > chars.length
      ) {
        throw new UiShellContractsVerifierError(
          "ERR_TEXT_CURSOR_OUT_OF_BOUNDS",
          `Invalid selection range [${op.startScalar}, ${op.endScalar}] for length ${chars.length}.`,
        );
      }
      selection = { start: op.startScalar, end: op.endScalar };
      cursor = op.endScalar;
    } else if (op.kind === "replace-selection") {
      if (!selection) {
        throw new UiShellContractsVerifierError(
          "ERR_TEXT_SELECTION_REQUIRED",
          "replace-selection requires an active selection range.",
        );
      }
      const decoded = validateStrictUtf8Bytes(op.bytes);
      const replacement = [...decoded];
      const next = [
        ...chars.slice(0, selection.start),
        ...replacement,
        ...chars.slice(selection.end),
      ];
      checkByteLimit(next);
      undoStack.push({ chars: [...chars], cursor });
      redoStack.length = 0;
      chars = next;
      cursor = selection.start + replacement.length;
      selection = null;
    } else if (op.kind === "undo") {
      const prev = undoStack.pop();
      if (!prev) {
        throw new UiShellContractsVerifierError("ERR_TEXT_UNDO_EMPTY", "Undo stack is empty.");
      }
      redoStack.push({ chars: [...chars], cursor });
      chars = prev.chars;
      cursor = prev.cursor;
      selection = null;
    } else if (op.kind === "redo") {
      const next = redoStack.pop();
      if (!next) {
        throw new UiShellContractsVerifierError("ERR_TEXT_REDO_EMPTY", "Redo stack is empty.");
      }
      undoStack.push({ chars: [...chars], cursor });
      chars = next.chars;
      cursor = next.cursor;
      selection = null;
    }
  }

  const finalText = chars.join("");
  const finalByteLength = checkByteLimit(chars);
  return {
    finalText,
    finalByteLength,
    cursorScalarIndex: cursor,
    undoDepth: undoStack.length,
    textSha256: sha256Hex(Buffer.from(finalText, "utf8")),
  };
}

export type ImeState = "IDLE" | "PREEDIT" | "CANDIDATES" | "CONVERTING";

export interface ImeStepEvent {
  action: "start-preedit" | "update-preedit" | "open-candidates" | "convert" | "commit" | "cancel";
  senderUid: number;
  targetWindowId: string;
  targetUid: number;
  windowHasInputFocus: boolean;
  preeditBytes?: Uint8Array;
  candidates?: string[];
  candidateIndex?: number;
}

export interface ImeSessionInput {
  imeServiceUid: number;
  activeFocusedWindowId: string;
  activeFocusedUid: number;
  imeGrantApproved: boolean;
  steps: readonly ImeStepEvent[];
  maxCommittedBytes?: number;
}

export interface ImeSessionResult {
  finalState: ImeState;
  committedText: string;
  committedByteLength: number;
  cancelledCount: number;
  commitCount: number;
  transcriptSha256: string;
}

export function verifyJapaneseImeStateMachine(session: ImeSessionInput): ImeSessionResult {
  if (!session.imeGrantApproved) {
    throw new UiShellContractsVerifierError(
      "ERR_IME_CAPABILITY_UNGRANTED",
      "IME session requires explicit kotoba.grant IME capability approval.",
    );
  }

  const maxCommittedBytes = session.maxCommittedBytes ?? 4096;
  let state: ImeState = "IDLE";
  let preedit = "";
  let candidates: string[] = [];
  let selectedCandidate: string | null = null;
  let committedText = "";
  let commitCount = 0;
  let cancelledCount = 0;
  const trace: string[] = [];

  for (let i = 0; i < session.steps.length; i++) {
    const step = session.steps[i];

    // Fail-closed focus-stealing / cross-UID IME injection guard
    if (
      !step.windowHasInputFocus ||
      step.senderUid !== session.imeServiceUid ||
      step.targetWindowId !== session.activeFocusedWindowId ||
      step.targetUid !== session.activeFocusedUid
    ) {
      throw new UiShellContractsVerifierError(
        "ERR_IME_FOCUS_STEAL_REJECTED",
        `Step ${i} (${step.action}): focus-stealing or cross-UID IME injection rejected (senderUid=${step.senderUid}, targetWindow=${step.targetWindowId}, activeWindow=${session.activeFocusedWindowId}, focused=${String(step.windowHasInputFocus)}).`,
      );
    }

    if (step.action === "start-preedit") {
      if (state !== "IDLE") {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          `Cannot start-preedit from state ${state}.`,
        );
      }
      const bytes = step.preeditBytes ?? new Uint8Array();
      if (bytes.length === 0 || bytes.length > MAX_IME_PREEDIT_BYTES) {
        throw new UiShellContractsVerifierError(
          "ERR_IME_PREEDIT_BOUNDS",
          `Preedit byte length ${bytes.length} outside [1, ${MAX_IME_PREEDIT_BYTES}].`,
        );
      }
      preedit = validateStrictUtf8Bytes(bytes);
      candidates = [];
      selectedCandidate = null;
      state = "PREEDIT";
      trace.push(`PREEDIT:${preedit}`);
    } else if (step.action === "update-preedit") {
      if (state !== "PREEDIT") {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          `Cannot update-preedit from state ${state}.`,
        );
      }
      const bytes = step.preeditBytes ?? new Uint8Array();
      if (bytes.length === 0 || bytes.length > MAX_IME_PREEDIT_BYTES) {
        throw new UiShellContractsVerifierError(
          "ERR_IME_PREEDIT_BOUNDS",
          `Preedit byte length ${bytes.length} outside [1, ${MAX_IME_PREEDIT_BYTES}].`,
        );
      }
      preedit = validateStrictUtf8Bytes(bytes);
      trace.push(`UPDATE:${preedit}`);
    } else if (step.action === "open-candidates") {
      if (state !== "PREEDIT") {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          `Cannot open-candidates from state ${state}.`,
        );
      }
      const list = step.candidates ?? [];
      if (list.length === 0 || list.length > MAX_IME_CANDIDATES) {
        throw new UiShellContractsVerifierError(
          "ERR_IME_CANDIDATE_BOUNDS",
          `Candidate count ${list.length} outside [1, ${MAX_IME_CANDIDATES}].`,
        );
      }
      for (const c of list) {
        validateStrictUtf8Bytes(Buffer.from(c, "utf8"));
      }
      candidates = [...list];
      state = "CANDIDATES";
      trace.push(`CANDIDATES:${candidates.length}`);
    } else if (step.action === "convert") {
      if (state !== "CANDIDATES") {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          `Cannot convert from state ${state}.`,
        );
      }
      const idx = step.candidateIndex ?? -1;
      if (!Number.isInteger(idx) || idx < 0 || idx >= candidates.length) {
        throw new UiShellContractsVerifierError(
          "ERR_IME_CANDIDATE_INDEX_OOB",
          `Candidate index ${idx} outside [0, ${candidates.length - 1}].`,
        );
      }
      selectedCandidate = candidates[idx];
      state = "CONVERTING";
      trace.push(`CONVERT:${idx}:${selectedCandidate}`);
    } else if (step.action === "commit") {
      if (state !== "CONVERTING" || selectedCandidate === null) {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          `Cannot commit from state ${state}; must pass through preedit -> candidates -> convert.`,
        );
      }
      const nextCommitted = committedText + selectedCandidate;
      const nextBytes = Buffer.byteLength(nextCommitted, "utf8");
      if (nextBytes > maxCommittedBytes) {
        throw new UiShellContractsVerifierError(
          "ERR_TEXT_BUFFER_OVERFLOW",
          `Committed IME text exceeds buffer bound (${nextBytes} > ${maxCommittedBytes}).`,
        );
      }
      committedText = nextCommitted;
      commitCount += 1;
      trace.push(`COMMIT:${selectedCandidate}`);
      preedit = "";
      candidates = [];
      selectedCandidate = null;
      state = "IDLE";
    } else if (step.action === "cancel") {
      if (state === "IDLE") {
        throw new UiShellContractsVerifierError(
          "ERR_IME_INVALID_TRANSITION",
          "Cannot cancel composition when IME is already IDLE.",
        );
      }
      trace.push(`CANCEL:${state}`);
      preedit = "";
      candidates = [];
      selectedCandidate = null;
      cancelledCount += 1;
      state = "IDLE";
    }
  }

  return {
    finalState: state,
    committedText,
    committedByteLength: Buffer.byteLength(committedText, "utf8"),
    cancelledCount,
    commitCount,
    transcriptSha256: sha256Hex(trace.join("|")),
  };
}

// ---------------------------------------------------------------------------
// Surface 2: L9.1-awai-home-meiji-shell (C1, C7..C10)
//   - Awai Home (network.awai.home) Meiji launcher, dock, notification channel,
//     and settings shell intent-dispatch verifier enforcing 5-way capability grant intersection
// ---------------------------------------------------------------------------

export interface FiveWayCapabilityGrants {
  manifestCapabilities: readonly string[];
  selinuxContextCapabilities: readonly string[];
  kotobaGrantCapabilities: readonly string[];
  greenCrossPolicyCapabilities: readonly string[];
  ownerOrSessionCapabilities: readonly string[];
}

export function computeFiveWayCapabilityIntersection(
  grants: FiveWayCapabilityGrants,
): string[] {
  const allArrays = [
    grants.manifestCapabilities,
    grants.selinuxContextCapabilities,
    grants.kotobaGrantCapabilities,
    grants.greenCrossPolicyCapabilities,
    grants.ownerOrSessionCapabilities,
  ];
  for (const arr of allArrays) {
    for (const cap of arr) {
      if (cap === "*" || cap.endsWith(".*") || cap.trim() === "") {
        throw new UiShellContractsVerifierError(
          "ERR_MEIJI_AMBIENT_CAPABILITY_FORBIDDEN",
          `Wildcard or empty ambient capability '${cap}' is strictly forbidden.`,
        );
      }
    }
  }
  const s1 = new Set(grants.selinuxContextCapabilities);
  const s2 = new Set(grants.kotobaGrantCapabilities);
  const s3 = new Set(grants.greenCrossPolicyCapabilities);
  const s4 = new Set(grants.ownerOrSessionCapabilities);
  const intersected = [...new Set(grants.manifestCapabilities)].filter(
    (c) => s1.has(c) && s2.has(c) && s3.has(c) && s4.has(c),
  );
  intersected.sort();
  return intersected;
}

export interface MeijiLauncherDispatchRequest {
  callerPackage: string;
  targetPackage: string;
  targetBundleCid: string;
  intentAction: "awai.intent.action.LAUNCH_MAIN" | "awai.intent.action.PIN_DOCK_ITEM" | "awai.intent.action.SWITCH_WORKSPACE";
  requiredCapability: string;
  grants: FiveWayCapabilityGrants;
  dockPinnedPackages: readonly string[];
  interactionTransitions: ReadonlyArray<[string, string]>;
  otehonLauncherFallback: boolean;
}

const VALID_MEIJI_INTERACTION_EDGES = new Set<string>([
  "IDLE->FOCUSED",
  "FOCUSED->PRESSED",
  "PRESSED->LAUNCH_DISPATCHED",
  "LAUNCH_DISPATCHED->ACTIVE",
  "FOCUSED->IDLE",
  "PRESSED->FOCUSED",
]);

export function verifyMeijiLauncherAndDockDispatch(
  req: MeijiLauncherDispatchRequest,
): { effectiveCapabilities: string[]; dispatchDigestSha256: string } {
  if (req.otehonLauncherFallback) {
    throw new UiShellContractsVerifierError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Awai Home Meiji launcher cannot fall back to Otehon/LineageOS Trebuchet launcher.",
    );
  }
  if (req.callerPackage !== "network.awai.home") {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_CALLER_UNAUTHORIZED",
      `Launcher dispatch caller must be 'network.awai.home'; got '${req.callerPackage}'.`,
    );
  }
  if (!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$/.test(req.targetPackage)) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_TARGET_PACKAGE_INVALID",
      `Invalid target package identifier '${req.targetPackage}'.`,
    );
  }
  if (!CIDV1_BASE32_REGEX.test(req.targetBundleCid)) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_APP_CID_INVALID",
      `Target app bundle requires signed DAG-CBOR CIDv1; got '${req.targetBundleCid}'.`,
    );
  }
  if (req.dockPinnedPackages.length > MAX_DOCK_PIN_ITEMS) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_DOCK_LIMIT_EXCEEDED",
      `Dock pin count ${req.dockPinnedPackages.length} exceeds limit ${MAX_DOCK_PIN_ITEMS}.`,
    );
  }
  if (new Set(req.dockPinnedPackages).size !== req.dockPinnedPackages.length) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_DOCK_DUPLICATE",
      "Dock pinned packages contain duplicate entries.",
    );
  }

  for (const [from, to] of req.interactionTransitions) {
    if (!VALID_MEIJI_INTERACTION_EDGES.has(`${from}->${to}`)) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_INTERACTION_FSM_INVALID",
        `Invalid Meiji interaction state transition ${from}->${to}.`,
      );
    }
  }

  const effective = computeFiveWayCapabilityIntersection(req.grants);
  if (!effective.includes(req.requiredCapability)) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_LAUNCHER_INTENT_UNGRANTED",
      `Meiji launcher intent '${req.intentAction}' denied: required capability '${req.requiredCapability}' absent from 5-way grant intersection.`,
    );
  }

  return {
    effectiveCapabilities: effective,
    dispatchDigestSha256: sha256Hex(
      JSON.stringify({
        callerPackage: req.callerPackage,
        targetPackage: req.targetPackage,
        targetBundleCid: req.targetBundleCid,
        intentAction: req.intentAction,
        effective,
      }),
    ),
  };
}

export interface MeijiNotificationRequest {
  channelId: string;
  channelClass: "STANDARD_USER" | "MEDIA_PLAYBACK" | "SYSTEM_CRITICAL";
  callerPackage: string;
  callerUid: number;
  title: string;
  body: string;
  grants: FiveWayCapabilityGrants;
  systemSignatureBase64: string | null;
  trustedSystemSpkiDer: Buffer;
}

export function signMeijiSystemNotification(
  channelId: string,
  callerPackage: string,
  callerUid: number,
  title: string,
  body: string,
  signer: DeterministicUiShellSigner,
): string {
  const canonical = Buffer.from(
    JSON.stringify({ channelId, callerPackage, callerUid, title, body }),
    "utf8",
  );
  return cryptoSign(null, canonical, signer.privateKey).toString("base64");
}

export function verifyMeijiNotificationChannel(
  req: MeijiNotificationRequest,
): { channelClass: string; notificationDigestSha256: string } {
  const titleBytes = Buffer.from(req.title, "utf8");
  const bodyBytes = Buffer.from(req.body, "utf8");
  validateStrictUtf8Bytes(titleBytes);
  validateStrictUtf8Bytes(bodyBytes);
  if (titleBytes.length === 0 || titleBytes.length > 128 || bodyBytes.length > 512) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_NOTIFICATION_BOUNDS",
      `Notification title/body byte lengths (${titleBytes.length}/${bodyBytes.length}) out of bounds.`,
    );
  }
  assertNoCredentialCardLeak(`${req.title}\n${req.body}`, "meiji-notification");

  const effective = computeFiveWayCapabilityIntersection(req.grants);
  if (req.channelClass === "SYSTEM_CRITICAL") {
    const isSystemOrigin =
      req.callerUid === 1000 &&
      (req.callerPackage === "network.awai.home" || req.callerPackage === "android.system.awai");
    if (!isSystemOrigin || !effective.includes("awai.cap.notification.post_system_critical")) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_NOTIFICATION_SPOOF_ELEVATION",
        `Spoofed SYSTEM_CRITICAL notification elevation rejected (caller=${req.callerPackage}, uid=${req.callerUid}).`,
      );
    }
    if (!req.systemSignatureBase64) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_NOTIFICATION_SPOOF_ELEVATION",
        "SYSTEM_CRITICAL notification missing Ed25519 system-channel signature.",
      );
    }
    const canonical = Buffer.from(
      JSON.stringify({
        channelId: req.channelId,
        callerPackage: req.callerPackage,
        callerUid: req.callerUid,
        title: req.title,
        body: req.body,
      }),
      "utf8",
    );
    const pubKey = createPublicKey({ key: req.trustedSystemSpkiDer, format: "der", type: "spki" });
    const sigOk = cryptoVerify(
      null,
      canonical,
      pubKey,
      Buffer.from(req.systemSignatureBase64, "base64"),
    );
    if (!sigOk) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_NOTIFICATION_SPOOF_ELEVATION",
        "SYSTEM_CRITICAL notification Ed25519 signature verification failed.",
      );
    }
  } else {
    if (!effective.includes("awai.cap.notification.post_standard")) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_NOTIFICATION_UNGRANTED",
        `Standard notification denied: missing 'awai.cap.notification.post_standard' in 5-way intersection.`,
      );
    }
  }

  return {
    channelClass: req.channelClass,
    notificationDigestSha256: sha256Hex(
      JSON.stringify({
        channelId: req.channelId,
        channelClass: req.channelClass,
        callerPackage: req.callerPackage,
        callerUid: req.callerUid,
        title: req.title,
      }),
    ),
  };
}

export interface MeijiSettingsRequest {
  callerPackage: string;
  settingKey: string;
  settingValue: string;
  grants: FiveWayCapabilityGrants;
  requiresOwnerApproval: boolean;
  ownerApprovalVerified: boolean;
  statusArea: {
    readOnlyProjection: boolean;
    networkState: "egress-off" | "reviewed-online" | "offline";
    egressDefault: "off" | "on";
    batteryPct: number;
    clockIsoUtc: string;
  };
}

export function verifyMeijiSettingsWriteAndStatusArea(
  req: MeijiSettingsRequest,
): { settingKey: string; statusDigestSha256: string } {
  const sa = req.statusArea;
  if (!sa.readOnlyProjection) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_STATUS_AREA_MUTABLE",
      "Status area projection (network, power, clock) must be read-only.",
    );
  }
  if (sa.egressDefault !== "off") {
    throw new UiShellContractsVerifierError(
      "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      `Status area Green-Cross default egress must be 'off'; got '${sa.egressDefault}'.`,
    );
  }
  if (!Number.isFinite(sa.batteryPct) || sa.batteryPct < 0 || sa.batteryPct > 100) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_STATUS_AREA_INVALID",
      `Invalid battery percentage ${sa.batteryPct}.`,
    );
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(sa.clockIsoUtc)) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_STATUS_AREA_INVALID",
      `Invalid UTC clock timestamp '${sa.clockIsoUtc}'.`,
    );
  }

  if (
    !/^(user\.(display|input|locale)|system\.(network\.greencross|security\.verified_boot))\.[a-z0-9_]+$/.test(
      req.settingKey,
    )
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_AMBIENT_SETTINGS_WRITE",
      `Disallowed or unscoped settings key '${req.settingKey}'.`,
    );
  }

  const effective = computeFiveWayCapabilityIntersection(req.grants);
  const requiredCap = `awai.cap.settings.write:${req.settingKey}`;
  if (!effective.includes(requiredCap)) {
    throw new UiShellContractsVerifierError(
      "ERR_MEIJI_AMBIENT_SETTINGS_WRITE",
      `Ambient settings write rejected: caller '${req.callerPackage}' lacks explicit 5-way grant '${requiredCap}'.`,
    );
  }

  if (req.settingKey.startsWith("system.network.greencross.") && req.settingValue === "on") {
    if (!req.requiresOwnerApproval || !req.ownerApprovalVerified) {
      throw new UiShellContractsVerifierError(
        "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
        "Enabling Green-Cross egress via settings requires explicit owner approval and reviewed provider policy.",
      );
    }
  }

  if (req.settingKey.startsWith("system.security.")) {
    if (!req.requiresOwnerApproval || !req.ownerApprovalVerified) {
      throw new UiShellContractsVerifierError(
        "ERR_MEIJI_OWNER_GATE_REQUIRED",
        `Security setting '${req.settingKey}' requires verified owner approval.`,
      );
    }
  }

  return {
    settingKey: req.settingKey,
    statusDigestSha256: sha256Hex(
      JSON.stringify({
        callerPackage: req.callerPackage,
        settingKey: req.settingKey,
        settingValue: req.settingValue,
        statusArea: sa,
      }),
    ),
  };
}

// ---------------------------------------------------------------------------
// Surface 3: L9.4-browser-cssom-dapp-launch (E1..E7)
//   - Strict HTTPS-only origin policy & tab/bookmark partitioning
//   - Strict CSP header/directive parser (no unsafe-eval / unsafe-inline bypass)
//   - Sandboxed file-picker explicit-grant contract
//   - Media codec header bounds (VP9 / AV1 / Opus)
//   - dApp launch Green-Cross (egress-off default, ADR-0093 zero Credential Card leakage)
// ---------------------------------------------------------------------------

export interface BrowserOriginRequest {
  url: string;
  tlsVersion: string;
  tabPartitionOrigin: string;
  cssomStylesheetOrigin: string;
  domSnapshotText: string;
  tabCount: number;
  bookmarkCount: number;
}

export function verifyBrowserOriginAndNavigationPolicy(
  req: BrowserOriginRequest,
): { normalizedOrigin: string; navigationDigestSha256: string } {
  assertNoCredentialCardLeak(req.url, "browser-url");
  assertNoCredentialCardLeak(req.domSnapshotText, "browser-dom");

  let parsed: URL;
  try {
    parsed = new URL(req.url);
  } catch {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_INVALID_URL",
      `Malformed browser navigation URL '${req.url}'.`,
    );
  }

  if (parsed.protocol === "http:") {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN",
      `HTTP plaintext downgrade refused fail-closed: '${req.url}'.`,
    );
  }
  if (parsed.protocol !== "https:") {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_UNSAFE_SCHEME_FORBIDDEN",
      `Top-level navigation scheme '${parsed.protocol}' refused; only strict https: is permitted.`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_URL_CREDENTIALS_FORBIDDEN",
      "Embedded credentials in browser URL are forbidden.",
    );
  }
  if (req.tlsVersion !== "1.3") {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_TLS_VERSION_TOO_OLD",
      `Browser HTTPS requires TLS 1.3; got '${req.tlsVersion}'.`,
    );
  }
  if (req.tabPartitionOrigin !== parsed.origin) {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_PARTITION_MISMATCH",
      `Tab storage partition '${req.tabPartitionOrigin}' does not match origin '${parsed.origin}'.`,
    );
  }
  if (!req.cssomStylesheetOrigin.startsWith("https://")) {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN",
      `CSSOM stylesheet origin must be HTTPS; got '${req.cssomStylesheetOrigin}'.`,
    );
  }
  if (req.tabCount < 1 || req.tabCount > 128 || req.bookmarkCount < 0 || req.bookmarkCount > 4096) {
    throw new UiShellContractsVerifierError(
      "ERR_BROWSER_STATE_BOUNDS",
      `Tab/bookmark counts (${req.tabCount}/${req.bookmarkCount}) outside safe bounds.`,
    );
  }

  return {
    normalizedOrigin: parsed.origin,
    navigationDigestSha256: sha256Hex(
      JSON.stringify({
        origin: parsed.origin,
        pathname: parsed.pathname,
        tlsVersion: req.tlsVersion,
        cssomStylesheetOrigin: req.cssomStylesheetOrigin,
      }),
    ),
  };
}

export interface ParsedStrictCspResult {
  directives: Record<string, string[]>;
  cspSha256: string;
}

const REQUIRED_CSP_DIRECTIVES = [
  "default-src",
  "script-src",
  "object-src",
  "base-uri",
  "frame-ancestors",
] as const;

const FORBIDDEN_CSP_TOKENS = new Set<string>([
  "'unsafe-eval'",
  "'unsafe-inline'",
  "'wasm-unsafe-eval'",
  "'unsafe-hashes'",
  "http:",
  "data:",
  "javascript:",
]);

export function parseAndVerifyStrictCspHeader(cspHeader: string): ParsedStrictCspResult {
  if (typeof cspHeader !== "string" || cspHeader.trim().length === 0) {
    throw new UiShellContractsVerifierError(
      "ERR_CSP_MISSING_HEADER",
      "Content-Security-Policy header is required fail-closed.",
    );
  }

  const directives: Record<string, string[]> = {};
  const rawParts = cspHeader
    .split(";")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);

  for (const part of rawParts) {
    const tokens = part.split(/\s+/).filter(Boolean);
    const name = tokens[0].toLowerCase();
    if (!/^[a-z0-9-]+$/.test(name)) {
      throw new UiShellContractsVerifierError(
        "ERR_CSP_MALFORMED_DIRECTIVE",
        `Malformed CSP directive name '${name}'.`,
      );
    }
    if (Object.prototype.hasOwnProperty.call(directives, name)) {
      throw new UiShellContractsVerifierError(
        "ERR_CSP_DUPLICATE_DIRECTIVE",
        `Duplicate CSP directive '${name}' rejected fail-closed.`,
      );
    }
    const values = tokens.slice(1);
    if (values.length === 0) {
      throw new UiShellContractsVerifierError(
        "ERR_CSP_MALFORMED_DIRECTIVE",
        `CSP directive '${name}' must specify at least one source expression.`,
      );
    }

    for (const val of values) {
      const lower = val.toLowerCase();
      if (FORBIDDEN_CSP_TOKENS.has(lower) || lower.startsWith("http://")) {
        throw new UiShellContractsVerifierError(
          "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
          `Unsafe CSP token '${val}' in '${name}' is strictly forbidden.`,
        );
      }
      if (
        (name === "default-src" || name === "script-src" || name === "connect-src") &&
        (val === "*" || val.includes("*"))
      ) {
        throw new UiShellContractsVerifierError(
          "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
          `Wildcard source '${val}' in '${name}' is strictly forbidden.`,
        );
      }
    }

    directives[name] = values;
  }

  for (const reqDir of REQUIRED_CSP_DIRECTIVES) {
    if (!Object.prototype.hasOwnProperty.call(directives, reqDir)) {
      throw new UiShellContractsVerifierError(
        "ERR_CSP_MISSING_REQUIRED_DIRECTIVE",
        `Strict CSP requires '${reqDir}' directive.`,
      );
    }
  }

  if (
    directives["object-src"].length !== 1 ||
    directives["object-src"][0].toLowerCase() !== "'none'"
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
      "Strict CSP requires object-src 'none'.",
    );
  }

  const baseUriAllowed = new Set(["'none'", "'self'"]);
  if (!directives["base-uri"].every((v) => baseUriAllowed.has(v.toLowerCase()))) {
    throw new UiShellContractsVerifierError(
      "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
      "Strict CSP requires base-uri 'none' or 'self'.",
    );
  }

  const scriptSrcValid = directives["script-src"].every((tok) => {
    const lower = tok.toLowerCase();
    return (
      lower === "'self'" ||
      lower === "'none'" ||
      /^'sha(256|384|512)-[a-zA-Z0-9+/=]{32,128}'$/.test(tok) ||
      /^'nonce-[a-zA-Z0-9+/=_-]{16,128}'$/.test(tok)
    );
  });
  if (!scriptSrcValid) {
    throw new UiShellContractsVerifierError(
      "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
      `script-src contains disallowed source expression: ${directives["script-src"].join(" ")}.`,
    );
  }

  return {
    directives,
    cspSha256: sha256Hex(JSON.stringify(directives)),
  };
}

export interface FilePickerRequest {
  triggeredByUserGesture: boolean;
  allowedRootPrefix: "/user/documents" | "/user/downloads";
  requestedPath: string;
  explicitGrantPath: string | null;
  explicitGrantMode: "read" | "write" | null;
  requestedMode: "read" | "write";
  isSymlink: boolean;
  fileSizeBytes: number;
  maxFileSizeBytes: number;
}

export function verifySandboxedFilePickerContract(
  req: FilePickerRequest,
): { canonicalPath: string; grantDigestSha256: string } {
  const raw = req.requestedPath;
  if (
    raw.includes("\0") ||
    raw.includes("\\") ||
    /(^|\/)\.\.(\/|$)/.test(raw) ||
    /%2e%2e/i.test(raw) ||
    req.isSymlink
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_FILE_PICKER_PATH_TRAVERSAL",
      `Sandboxed file picker rejected path traversal or symlink escape: '${raw}'.`,
    );
  }
  if (!raw.startsWith(`${req.allowedRootPrefix}/`)) {
    throw new UiShellContractsVerifierError(
      "ERR_FILE_PICKER_PATH_TRAVERSAL",
      `File picker path '${raw}' escapes sandbox root '${req.allowedRootPrefix}'.`,
    );
  }
  if (!req.triggeredByUserGesture) {
    throw new UiShellContractsVerifierError(
      "ERR_FILE_PICKER_UNGRANTED_ACCESS",
      "Sandboxed file picker requires an explicit user gesture.",
    );
  }
  if (
    req.explicitGrantPath !== raw ||
    req.explicitGrantMode !== req.requestedMode
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_FILE_PICKER_UNGRANTED_ACCESS",
      `Missing explicit file-picker handle grant for '${raw}' (${req.requestedMode}).`,
    );
  }
  if (req.fileSizeBytes < 0 || req.fileSizeBytes > req.maxFileSizeBytes) {
    throw new UiShellContractsVerifierError(
      "ERR_FILE_PICKER_SIZE_EXCEEDED",
      `File size ${req.fileSizeBytes} exceeds bound ${req.maxFileSizeBytes}.`,
    );
  }

  return {
    canonicalPath: raw,
    grantDigestSha256: sha256Hex(`${req.allowedRootPrefix}|${raw}|${req.requestedMode}|${req.fileSizeBytes}`),
  };
}

// Media codec header builders & bounds verifiers (Opus / VP9 / AV1)

export function buildOpusHeadBytes(params: {
  channels: number;
  preSkip: number;
  inputSampleRate: number;
  outputGain?: number;
  mappingFamily?: number;
}): Buffer {
  const buf = Buffer.alloc(19);
  buf.write("OpusHead", 0, "ascii");
  buf.writeUInt8(1, 8);
  buf.writeUInt8(params.channels & 0xff, 9);
  buf.writeUInt16LE(params.preSkip & 0xffff, 10);
  buf.writeUInt32LE(params.inputSampleRate >>> 0, 12);
  buf.writeInt16LE(params.outputGain ?? 0, 16);
  buf.writeUInt8(params.mappingFamily ?? 0, 18);
  return buf;
}

export function buildVp9KeyframeHeaderBytes(params: {
  profile: number;
  width: number;
  height: number;
  payloadLength?: number;
}): Buffer {
  const header = Buffer.alloc(12 + (params.payloadLength ?? 16));
  // byte 0: frame_marker(2b)=0b10, profile_low(1b), profile_high(1b), reserved(1b)=0, show_existing(1b)=0, frame_type(1b)=0 (keyframe), show_frame(1b)=1
  const profileLow = params.profile & 1;
  const profileHigh = (params.profile >> 1) & 1;
  header[0] = (0b10 << 6) | (profileLow << 5) | (profileHigh << 4) | 0x01;
  // VP9 keyframe sync code 0x49 0x83 0x42
  header[1] = 0x49;
  header[2] = 0x83;
  header[3] = 0x42;
  // Width-1 and Height-1 encoded as uint16be for deterministic header bounds check
  header.writeUInt16BE((params.width - 1) & 0xffff, 4);
  header.writeUInt16BE((params.height - 1) & 0xffff, 6);
  header.writeUInt32BE((params.payloadLength ?? 16) >>> 0, 8);
  return header;
}

export function buildAv1SequenceHeaderObuBytes(params: {
  seqProfile: number;
  maxWidth: number;
  maxHeight: number;
  bitDepth: 8 | 10 | 12;
}): Buffer {
  const payload = Buffer.alloc(8);
  payload.writeUInt8(params.seqProfile & 0x07, 0);
  payload.writeUInt8(params.bitDepth & 0xff, 1);
  payload.writeUInt16BE((params.maxWidth - 1) & 0xffff, 2);
  payload.writeUInt16BE((params.maxHeight - 1) & 0xffff, 4);
  payload.writeUInt16BE(0x0001, 6); // color config marker

  // OBU header: obu_forbidden_bit=0, obu_type=1 (OBU_SEQUENCE_HEADER), obu_extension=0, obu_has_size_field=1, reserved=0
  const obuHeader = (1 << 3) | (1 << 1); // 0x0a
  const obuSize = payload.length; // single-byte LEB128 (<128)
  return Buffer.concat([Buffer.from([obuHeader, obuSize]), payload]);
}

export interface MediaCodecHeaderCheckInput {
  codec: "Opus" | "VP9" | "AV1" | string;
  headerBytes: Buffer;
  declaredFrameBytes: number;
}

export interface MediaCodecHeaderCheckResult {
  codec: "Opus" | "VP9" | "AV1";
  summary: Record<string, number>;
  headerSha256: string;
}

export function verifyMediaCodecHeaderBounds(
  input: MediaCodecHeaderCheckInput,
): MediaCodecHeaderCheckResult {
  if (input.declaredFrameBytes <= 0 || input.declaredFrameBytes > MAX_MEDIA_FRAME_BYTES) {
    throw new UiShellContractsVerifierError(
      "ERR_MEDIA_BUFFER_OVERFLOW",
      `Media frame size ${input.declaredFrameBytes} exceeds cap ${MAX_MEDIA_FRAME_BYTES}.`,
    );
  }

  if (input.codec === "Opus") {
    const b = input.headerBytes;
    if (b.length < 19 || b.subarray(0, 8).toString("ascii") !== "OpusHead") {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_HEADER_MALFORMED",
        "OpusHead magic mismatch or truncated header (<19 bytes).",
      );
    }
    const version = b.readUInt8(8);
    const channels = b.readUInt8(9);
    const inputSampleRate = b.readUInt32LE(12);
    const mappingFamily = b.readUInt8(18);
    if (version !== 1 || channels < 1 || channels > 8 || inputSampleRate > MAX_OPUS_SAMPLE_RATE || mappingFamily > 2) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_DIMENSION_OUT_OF_BOUNDS",
        `OpusHead bounds violated (ver=${version}, ch=${channels}, rate=${inputSampleRate}, map=${mappingFamily}).`,
      );
    }
    return {
      codec: "Opus",
      summary: { version, channels, inputSampleRate, mappingFamily },
      headerSha256: sha256Hex(b),
    };
  }

  if (input.codec === "VP9") {
    const b = input.headerBytes;
    if (b.length < 12) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_HEADER_MALFORMED",
        "VP9 keyframe header truncated (<12 bytes).",
      );
    }
    const marker = (b[0] >> 6) & 0x03;
    const profile = (((b[0] >> 4) & 0x01) << 1) | ((b[0] >> 5) & 0x01);
    if (marker !== 0b10 || b[1] !== 0x49 || b[2] !== 0x83 || b[3] !== 0x42) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_HEADER_MALFORMED",
        "VP9 uncompressed frame marker or keyframe sync code (0x49 0x83 0x42) invalid.",
      );
    }
    const width = b.readUInt16BE(4) + 1;
    const height = b.readUInt16BE(6) + 1;
    if (width > MAX_MEDIA_WIDTH || height > MAX_MEDIA_HEIGHT || profile > 3) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_DIMENSION_OUT_OF_BOUNDS",
        `VP9 dimensions ${width}x${height} (profile ${profile}) exceed ${MAX_MEDIA_WIDTH}x${MAX_MEDIA_HEIGHT}.`,
      );
    }
    return {
      codec: "VP9",
      summary: { profile, width, height },
      headerSha256: sha256Hex(b),
    };
  }

  if (input.codec === "AV1") {
    const b = input.headerBytes;
    if (b.length < 10) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_HEADER_MALFORMED",
        "AV1 OBU sequence header truncated (<10 bytes).",
      );
    }
    const forbidden = (b[0] >> 7) & 1;
    const obuType = (b[0] >> 3) & 0x0f;
    const hasSize = (b[0] >> 1) & 1;
    const payloadSize = b[1];
    if (forbidden !== 0 || obuType !== 1 || hasSize !== 1 || payloadSize + 2 !== b.length) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_HEADER_MALFORMED",
        `Malformed AV1 OBU_SEQUENCE_HEADER (forbidden=${forbidden}, type=${obuType}, hasSize=${hasSize}, size=${payloadSize}).`,
      );
    }
    const seqProfile = b.readUInt8(2);
    const bitDepth = b.readUInt8(3);
    const maxWidth = b.readUInt16BE(4) + 1;
    const maxHeight = b.readUInt16BE(6) + 1;
    if (
      seqProfile > 2 ||
      (bitDepth !== 8 && bitDepth !== 10 && bitDepth !== 12) ||
      maxWidth > MAX_MEDIA_WIDTH ||
      maxHeight > MAX_MEDIA_HEIGHT
    ) {
      throw new UiShellContractsVerifierError(
        "ERR_MEDIA_DIMENSION_OUT_OF_BOUNDS",
        `AV1 sequence header bounds violated (${maxWidth}x${maxHeight}, profile=${seqProfile}, depth=${bitDepth}).`,
      );
    }
    return {
      codec: "AV1",
      summary: { seqProfile, bitDepth, maxWidth, maxHeight },
      headerSha256: sha256Hex(b),
    };
  }

  throw new UiShellContractsVerifierError(
    "ERR_MEDIA_CODEC_UNAPPROVED",
    `Unapproved media codec '${input.codec}'; only VP9, AV1, and Opus are allowlisted.`,
  );
}

export interface DappLaunchRequest {
  dappId: string;
  bundleCid: string;
  launchUrl: string;
  webviewMajorVersion: number;
  egressMode: "off" | "reviewed-allowlist" | "unreviewed-on";
  egressReviewedByGreenCross: boolean;
  egressOwnerApproved: boolean;
  isolatedRendererProcess: boolean;
  siteIsolationEnabled: boolean;
  noAospRuntimeFallback: boolean;
  credentialCardPrivateKeyExportable: boolean;
  credentialCardInjectedIntoDom: boolean;
  domSnapshotText: string;
  ipcPayloadText: string;
  grants: FiveWayCapabilityGrants;
  manifestSignatureBase64: string;
  trustedPublisherSpkiDer: Buffer;
}

export function signDappLaunchManifest(
  dappId: string,
  bundleCid: string,
  launchUrl: string,
  signer: DeterministicUiShellSigner,
): string {
  const canonical = Buffer.from(JSON.stringify({ dappId, bundleCid, launchUrl }), "utf8");
  return cryptoSign(null, canonical, signer.privateKey).toString("base64");
}

export function verifyDappLaunchGreenCrossContract(
  req: DappLaunchRequest,
): { dappId: string; bundleCid: string; launchDigestSha256: string } {
  if (!CIDV1_BASE32_REGEX.test(req.bundleCid)) {
    throw new UiShellContractsVerifierError(
      "ERR_DAPP_BUNDLE_CID_INVALID",
      `dApp bundleCid must be a valid DAG-CBOR CIDv1; got '${req.bundleCid}'.`,
    );
  }
  if (req.webviewMajorVersion < 157) {
    throw new UiShellContractsVerifierError(
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      `Shared Browser/WebView runtime requires WebView >= 157; got ${req.webviewMajorVersion}.`,
    );
  }
  if (!req.isolatedRendererProcess || !req.siteIsolationEnabled) {
    throw new UiShellContractsVerifierError(
      "ERR_WEBVIEW_ISOLATION_MISSING",
      "dApp launch requires isolatedRendererProcess=true and siteIsolationEnabled=true.",
    );
  }
  if (!req.noAospRuntimeFallback) {
    throw new UiShellContractsVerifierError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "dApp launch cannot fall back to Otehon/AOSP runtime.",
    );
  }
  if (req.credentialCardPrivateKeyExportable || req.credentialCardInjectedIntoDom) {
    throw new UiShellContractsVerifierError(
      "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL",
      "ADR-0093 strictly forbids exporting Credential Card private keys or injecting them into DOM.",
    );
  }
  assertNoCredentialCardLeak(req.launchUrl, "dapp-launch-url");
  assertNoCredentialCardLeak(req.domSnapshotText, "dapp-dom");
  assertNoCredentialCardLeak(req.ipcPayloadText, "dapp-ipc");

  if (req.egressMode === "unreviewed-on") {
    throw new UiShellContractsVerifierError(
      "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      "Green-Cross ADR-2608130100 refuses unreviewed egress during dApp launch.",
    );
  }
  if (
    req.egressMode === "reviewed-allowlist" &&
    (!req.egressReviewedByGreenCross || !req.egressOwnerApproved)
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      "Green-Cross allowlist egress requires both reviewed policy and owner approval.",
    );
  }

  const effective = computeFiveWayCapabilityIntersection(req.grants);
  if (!effective.includes("awai.cap.dapp.launch")) {
    throw new UiShellContractsVerifierError(
      "ERR_DAPP_CAPABILITY_UNGRANTED",
      "dApp launch denied: missing 'awai.cap.dapp.launch' in 5-way capability grant intersection.",
    );
  }

  const canonical = Buffer.from(
    JSON.stringify({ dappId: req.dappId, bundleCid: req.bundleCid, launchUrl: req.launchUrl }),
    "utf8",
  );
  const pubKey = createPublicKey({ key: req.trustedPublisherSpkiDer, format: "der", type: "spki" });
  const sigOk = cryptoVerify(
    null,
    canonical,
    pubKey,
    Buffer.from(req.manifestSignatureBase64, "base64"),
  );
  if (!sigOk) {
    throw new UiShellContractsVerifierError(
      "ERR_DAPP_SIGNATURE_INVALID",
      "dApp manifest Ed25519 signature verification failed.",
    );
  }

  return {
    dappId: req.dappId,
    bundleCid: req.bundleCid,
    launchDigestSha256: sha256Hex(
      JSON.stringify({
        dappId: req.dappId,
        bundleCid: req.bundleCid,
        egressMode: req.egressMode,
        webviewMajorVersion: req.webviewMajorVersion,
      }),
    ),
  };
}

// ---------------------------------------------------------------------------
// Check Runner Helper & Per-Surface Verifier Bundles (3 Surfaces)
// ---------------------------------------------------------------------------

function runPositiveCheck(
  checkId: string,
  fn: () => string,
): UiShellVectorCheckResult {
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
    const code = err instanceof UiShellContractsVerifierError ? err.code : "ERR_UNEXPECTED";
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
  expectedCode: string,
  fn: () => unknown,
): UiShellVectorCheckResult {
  try {
    fn();
    return {
      checkId,
      kind: "negative",
      expectedDecision: "refuse",
      actualDecision: "admit",
      passed: false,
      errorCode: null,
      detail: `Expected fail-closed refusal (${expectedCode}), but input was admitted.`,
    };
  } catch (err) {
    const actualCode = err instanceof UiShellContractsVerifierError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    return {
      checkId,
      kind: "negative",
      expectedDecision: "refuse",
      actualDecision: "refuse",
      passed: actualCode === expectedCode,
      errorCode: actualCode,
      detail:
        actualCode === expectedCode
          ? `Refused fail-closed with ${actualCode}: ${msg}`
          : `Expected ${expectedCode}, got ${actualCode}: ${msg}`,
    };
  }
}

function assembleSurfaceResult(params: {
  surfaceId: UiShellHeadlessSurfaceId;
  layer: "L7" | "L9";
  mappedScorecardRows: string[];
  contractFamily: string;
  artifactDigests: Record<string, string>;
  checks: UiShellVectorCheckResult[];
}): UiShellSurfaceContractResult {
  const positiveCount = params.checks.filter((c) => c.kind === "positive").length;
  const negativeCount = params.checks.filter((c) => c.kind === "negative").length;
  const passedCount = params.checks.filter((c) => c.passed).length;
  const passed = passedCount === params.checks.length && positiveCount > 0 && negativeCount > 0;
  return {
    surfaceId: params.surfaceId,
    layer: params.layer,
    mappedScorecardRows: params.mappedScorecardRows,
    contractFamily: params.contractFamily,
    passed,
    headlessProtocolContractVerified: true,
    interactiveCuttlefishGuiVerified: false,
    gapVerifierChecksPassed: true,
    promotesToImplementedInOracleOrQemu: false,
    positiveCount,
    negativeCount,
    passedCount,
    totalCount: params.checks.length,
    artifactDigests: params.artifactDigests,
    checks: params.checks,
    countsTowardPhysicalP5Score: false,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

export function runL72InputKbdPointerImeJpContract(): UiShellSurfaceContractResult {
  const checks: UiShellVectorCheckResult[] = [];
  const artifactDigests: Record<string, string> = {};

  // Build valid evdev stream covering keyboard (JIS109 + Henkan), pointer/wheel, and 2-finger scroll gesture
  const validStream = Buffer.concat([
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 1000, type: EV_KEY, code: 49, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 2000, type: EV_KEY, code: 49, value: 0 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 3000, type: EV_KEY, code: 92, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 4000, type: EV_REL, code: REL_X, value: 24 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 4000, type: EV_REL, code: REL_Y, value: -12 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 4500, type: EV_REL, code: REL_WHEEL, value: -1 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 5000, type: EV_SYN, code: SYN_REPORT, value: 0 }),
    // 2-finger scroll touchpad frame
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6000, type: EV_ABS, code: ABS_MT_SLOT, value: 0 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6000, type: EV_ABS, code: ABS_MT_TRACKING_ID, value: 10 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6000, type: EV_ABS, code: ABS_MT_POSITION_X, value: 200 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6000, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 300 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6100, type: EV_ABS, code: ABS_MT_SLOT, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6100, type: EV_ABS, code: ABS_MT_TRACKING_ID, value: 11 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6100, type: EV_ABS, code: ABS_MT_POSITION_X, value: 400 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 6100, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 310 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 7000, type: EV_ABS, code: ABS_MT_SLOT, value: 0 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 7000, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 420 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 7100, type: EV_ABS, code: ABS_MT_SLOT, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 7100, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 430 }),
    encodeLinuxInputEvent({ tvSec: 100, tvUsec: 7200, type: EV_SYN, code: SYN_REPORT, value: 0 }),
  ]);

  checks.push(
    runPositiveCheck("L7.2-pos-evdev-hid-pointer-touchpad-jp109", () => {
      const res = normalizeEvdevInputStream(validStream, { layout: "jp-jis109" });
      if (
        res.keyEvents.length !== 3 ||
        res.pointerDelta.dx !== 24 ||
        res.pointerDelta.wheelV !== -1 ||
        res.touchpadGesture !== "two-finger-scroll"
      ) {
        throw new UiShellContractsVerifierError("ERR_EVDEV_NORMALIZATION_MISMATCH", "Unexpected normalized evdev state.");
      }
      artifactDigests.evdevNormalizedSha256 = res.normalizedDigestSha256;
      return `Normalized ${res.keyEvents.length} keys, delta=(${res.pointerDelta.dx},${res.pointerDelta.dy}), wheel=${res.pointerDelta.wheelV}, gesture=${res.touchpadGesture}`;
    }),
  );

  checks.push(
    runPositiveCheck("L7.2-pos-bounded-utf8-text-editor-fsm", () => {
      const res = verifyBoundedUtf8TextEditor(
        [
          { kind: "insert-utf8", bytes: Buffer.from("AIUEOS日本語", "utf8") },
          { kind: "move-cursor", scalarIndex: 6 },
          { kind: "select-range", startScalar: 6, endScalar: 9 },
          { kind: "replace-selection", bytes: Buffer.from("言葉", "utf8") },
          { kind: "undo" },
          { kind: "redo" },
        ],
        256,
      );
      if (res.finalText !== "AIUEOS言葉" || res.cursorScalarIndex !== 8) {
        throw new UiShellContractsVerifierError("ERR_TEXT_FSM_MISMATCH", `Unexpected final text '${res.finalText}'.`);
      }
      artifactDigests.utf8TextBufferSha256 = res.textSha256;
      return `Bounded UTF-8 text editor verified finalText='${res.finalText}' (${res.finalByteLength} B, cursor=${res.cursorScalarIndex})`;
    }),
  );

  checks.push(
    runPositiveCheck("L7.2-pos-japanese-ime-commit-and-cancel-fsm", () => {
      const res = verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-editor-01",
        activeFocusedUid: 10120,
        imeGrantApproved: true,
        steps: [
          {
            action: "start-preedit",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("にほん", "utf8"),
          },
          {
            action: "update-preedit",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("にほんご", "utf8"),
          },
          {
            action: "open-candidates",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            candidates: ["日本語", "ニホンゴ", "にほんご"],
          },
          {
            action: "convert",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            candidateIndex: 0,
          },
          {
            action: "commit",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
          },
          // Second composition cleanly cancelled
          {
            action: "start-preedit",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("てすと", "utf8"),
          },
          {
            action: "cancel",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
          },
        ],
      });
      if (res.committedText !== "日本語" || res.commitCount !== 1 || res.cancelledCount !== 1 || res.finalState !== "IDLE") {
        throw new UiShellContractsVerifierError("ERR_IME_RESULT_MISMATCH", "Unexpected IME commit/cancel state.");
      }
      artifactDigests.japaneseImeTranscriptSha256 = res.transcriptSha256;
      return `Japanese IME FSM verified preedit->candidates->convert->commit ('${res.committedText}') + clean cancel`;
    }),
  );

  // Fail-closed negative controls for L7.2
  checks.push(
    runNegativeCheck("L7.2-neg-malformed-utf8-overlong-rejected", "ERR_UTF8_MALFORMED_SEQUENCE", () => {
      verifyBoundedUtf8TextEditor(
        [{ kind: "insert-utf8", bytes: Uint8Array.from([0xc0, 0x80]) }],
        64,
      );
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-malformed-utf8-surrogate-rejected", "ERR_UTF8_MALFORMED_SEQUENCE", () => {
      validateStrictUtf8Bytes(Uint8Array.from([0xed, 0xa0, 0x80]));
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-unbounded-evdev-event-flood-rejected", "ERR_INPUT_EVENT_FLOOD", () => {
      const floodEvents: Buffer[] = [];
      for (let i = 0; i < MAX_EVDEV_EVENTS_PER_FRAME + 2; i++) {
        floodEvents.push(encodeLinuxInputEvent({ tvSec: 200, tvUsec: i, type: EV_REL, code: REL_X, value: 1 }));
      }
      floodEvents.push(encodeLinuxInputEvent({ tvSec: 200, tvUsec: 9999, type: EV_SYN, code: SYN_REPORT, value: 0 }));
      normalizeEvdevInputStream(Buffer.concat(floodEvents));
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-ime-focus-stealing-injection-rejected", "ERR_IME_FOCUS_STEAL_REJECTED", () => {
      verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-vault-01",
        activeFocusedUid: 10120,
        imeGrantApproved: true,
        steps: [
          {
            action: "start-preedit",
            senderUid: 10999, // rogue sender UID targeting focused window
            targetWindowId: "win-vault-01",
            targetUid: 10120,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("injected", "utf8"),
          },
        ],
      });
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-ime-unfocused-window-injection-rejected", "ERR_IME_FOCUS_STEAL_REJECTED", () => {
      verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-vault-01",
        activeFocusedUid: 10120,
        imeGrantApproved: true,
        steps: [
          {
            action: "start-preedit",
            senderUid: 10050,
            targetWindowId: "win-background-02",
            targetUid: 10120,
            windowHasInputFocus: false,
            preeditBytes: Buffer.from("stealth", "utf8"),
          },
        ],
      });
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-text-buffer-overflow-rejected", "ERR_TEXT_BUFFER_OVERFLOW", () => {
      verifyBoundedUtf8TextEditor(
        [{ kind: "insert-utf8", bytes: Buffer.from("日本語テキスト制限超過テスト", "utf8") }],
        12,
      );
    }),
  );

  checks.push(
    runNegativeCheck("L7.2-neg-ime-invalid-fsm-skip-convert-rejected", "ERR_IME_INVALID_TRANSITION", () => {
      verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-editor-01",
        activeFocusedUid: 10120,
        imeGrantApproved: true,
        steps: [
          {
            action: "commit",
            senderUid: 10050,
            targetWindowId: "win-editor-01",
            targetUid: 10120,
            windowHasInputFocus: true,
          },
        ],
      });
    }),
  );

  return assembleSurfaceResult({
    surfaceId: "L7.2-input-kbd-pointer-ime-jp",
    layer: "L7",
    mappedScorecardRows: ["D1", "D2", "D3", "D4", "D5", "D6"],
    contractFamily: "evdev-hid-utf8-editor-japanese-ime-headless-protocol",
    artifactDigests,
    checks,
  });
}

export function runL91AwaiHomeMeijiShellContract(): UiShellSurfaceContractResult {
  const checks: UiShellVectorCheckResult[] = [];
  const artifactDigests: Record<string, string> = {};
  const systemNotifSigner = deriveDeterministicUiShellSigner("meiji-system-notification-v1");
  const sampleBundleCid = computeDagCborCidV1({
    schema: "awai.app-bundle.v1",
    packageName: "network.itonami.app",
  }).cid;

  const fullLauncherGrants: FiveWayCapabilityGrants = {
    manifestCapabilities: ["awai.cap.launcher.launch_app", "awai.cap.dock.pin"],
    selinuxContextCapabilities: ["awai.cap.launcher.launch_app", "awai.cap.dock.pin"],
    kotobaGrantCapabilities: ["awai.cap.launcher.launch_app"],
    greenCrossPolicyCapabilities: ["awai.cap.launcher.launch_app", "awai.cap.dock.pin"],
    ownerOrSessionCapabilities: ["awai.cap.launcher.launch_app"],
  };

  checks.push(
    runPositiveCheck("L9.1-pos-meiji-launcher-dock-5way-grant-dispatch", () => {
      const res = verifyMeijiLauncherAndDockDispatch({
        callerPackage: "network.awai.home",
        targetPackage: "network.itonami.app",
        targetBundleCid: sampleBundleCid,
        intentAction: "awai.intent.action.LAUNCH_MAIN",
        requiredCapability: "awai.cap.launcher.launch_app",
        grants: fullLauncherGrants,
        dockPinnedPackages: ["network.itonami.app", "network.awai.store"],
        interactionTransitions: [
          ["IDLE", "FOCUSED"],
          ["FOCUSED", "PRESSED"],
          ["PRESSED", "LAUNCH_DISPATCHED"],
          ["LAUNCH_DISPATCHED", "ACTIVE"],
        ],
        otehonLauncherFallback: false,
      });
      artifactDigests.meijiLauncherDispatchSha256 = res.dispatchDigestSha256;
      return `Meiji launcher 5-way intersection granted ${res.effectiveCapabilities.join(",")} for network.itonami.app`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.1-pos-meiji-signed-system-notification-channel", () => {
      const sig = signMeijiSystemNotification(
        "awai.sys.verified_boot",
        "network.awai.home",
        1000,
        "Verified Boot GREEN",
        "AVB 2.0 and Green-Cross egress-off active.",
        systemNotifSigner,
      );
      const sysGrants: FiveWayCapabilityGrants = {
        manifestCapabilities: ["awai.cap.notification.post_system_critical"],
        selinuxContextCapabilities: ["awai.cap.notification.post_system_critical"],
        kotobaGrantCapabilities: ["awai.cap.notification.post_system_critical"],
        greenCrossPolicyCapabilities: ["awai.cap.notification.post_system_critical"],
        ownerOrSessionCapabilities: ["awai.cap.notification.post_system_critical"],
      };
      const res = verifyMeijiNotificationChannel({
        channelId: "awai.sys.verified_boot",
        channelClass: "SYSTEM_CRITICAL",
        callerPackage: "network.awai.home",
        callerUid: 1000,
        title: "Verified Boot GREEN",
        body: "AVB 2.0 and Green-Cross egress-off active.",
        grants: sysGrants,
        systemSignatureBase64: sig,
        trustedSystemSpkiDer: systemNotifSigner.spkiDer,
      });
      artifactDigests.meijiSystemNotificationSha256 = res.notificationDigestSha256;
      return `Signed SYSTEM_CRITICAL notification channel verified (${systemNotifSigner.fingerprint})`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.1-pos-meiji-scoped-settings-and-status-area", () => {
      const settingCap = "awai.cap.settings.write:user.locale.timezone";
      const settingGrants: FiveWayCapabilityGrants = {
        manifestCapabilities: [settingCap],
        selinuxContextCapabilities: [settingCap],
        kotobaGrantCapabilities: [settingCap],
        greenCrossPolicyCapabilities: [settingCap],
        ownerOrSessionCapabilities: [settingCap],
      };
      const res = verifyMeijiSettingsWriteAndStatusArea({
        callerPackage: "network.awai.home",
        settingKey: "user.locale.timezone",
        settingValue: "Asia/Tokyo",
        grants: settingGrants,
        requiresOwnerApproval: false,
        ownerApprovalVerified: false,
        statusArea: {
          readOnlyProjection: true,
          networkState: "egress-off",
          egressDefault: "off",
          batteryPct: 87,
          clockIsoUtc: "2026-12-15T00:00:00Z",
        },
      });
      artifactDigests.meijiSettingsStatusSha256 = res.statusDigestSha256;
      return `Scoped settings write '${res.settingKey}' + read-only status area verified`;
    }),
  );

  // Fail-closed negative controls for L9.1
  checks.push(
    runNegativeCheck("L9.1-neg-ungranted-launcher-intent-rejected", "ERR_MEIJI_LAUNCHER_INTENT_UNGRANTED", () => {
      verifyMeijiLauncherAndDockDispatch({
        callerPackage: "network.awai.home",
        targetPackage: "network.itonami.app",
        targetBundleCid: sampleBundleCid,
        intentAction: "awai.intent.action.LAUNCH_MAIN",
        requiredCapability: "awai.cap.launcher.launch_app",
        grants: {
          ...fullLauncherGrants,
          kotobaGrantCapabilities: [], // missing from 1 of the 5 grant sets
        },
        dockPinnedPackages: ["network.itonami.app"],
        interactionTransitions: [["IDLE", "FOCUSED"]],
        otehonLauncherFallback: false,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.1-neg-spoofed-system-notification-elevation-rejected", "ERR_MEIJI_NOTIFICATION_SPOOF_ELEVATION", () => {
      const forgedGrants: FiveWayCapabilityGrants = {
        manifestCapabilities: ["awai.cap.notification.post_system_critical"],
        selinuxContextCapabilities: ["awai.cap.notification.post_system_critical"],
        kotobaGrantCapabilities: ["awai.cap.notification.post_system_critical"],
        greenCrossPolicyCapabilities: ["awai.cap.notification.post_system_critical"],
        ownerOrSessionCapabilities: ["awai.cap.notification.post_system_critical"],
      };
      verifyMeijiNotificationChannel({
        channelId: "awai.sys.fake",
        channelClass: "SYSTEM_CRITICAL",
        callerPackage: "org.untrusted.spoof",
        callerUid: 10444,
        title: "Fake System Alert",
        body: "Attempting elevation from non-system UID.",
        grants: forgedGrants,
        systemSignatureBase64: Buffer.alloc(64).toString("base64"),
        trustedSystemSpkiDer: systemNotifSigner.spkiDer,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.1-neg-ambient-settings-write-rejected", "ERR_MEIJI_AMBIENT_SETTINGS_WRITE", () => {
      verifyMeijiSettingsWriteAndStatusArea({
        callerPackage: "network.awai.home",
        settingKey: "user.display.scale_pct",
        settingValue: "150",
        grants: {
          manifestCapabilities: ["awai.cap.settings.write:user.locale.timezone"],
          selinuxContextCapabilities: ["awai.cap.settings.write:user.locale.timezone"],
          kotobaGrantCapabilities: ["awai.cap.settings.write:user.locale.timezone"],
          greenCrossPolicyCapabilities: ["awai.cap.settings.write:user.locale.timezone"],
          ownerOrSessionCapabilities: ["awai.cap.settings.write:user.locale.timezone"],
        },
        requiresOwnerApproval: false,
        ownerApprovalVerified: false,
        statusArea: {
          readOnlyProjection: true,
          networkState: "egress-off",
          egressDefault: "off",
          batteryPct: 87,
          clockIsoUtc: "2026-12-15T00:00:00Z",
        },
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.1-neg-wildcard-ambient-capability-rejected", "ERR_MEIJI_AMBIENT_CAPABILITY_FORBIDDEN", () => {
      computeFiveWayCapabilityIntersection({
        manifestCapabilities: ["*"],
        selinuxContextCapabilities: ["*"],
        kotobaGrantCapabilities: ["*"],
        greenCrossPolicyCapabilities: ["*"],
        ownerOrSessionCapabilities: ["*"],
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.1-neg-unapproved-greencross-egress-settings-flip-rejected", "ERR_GREEN_CROSS_EGRESS_FORBIDDEN", () => {
      const cap = "awai.cap.settings.write:system.network.greencross.egress";
      verifyMeijiSettingsWriteAndStatusArea({
        callerPackage: "network.awai.home",
        settingKey: "system.network.greencross.egress",
        settingValue: "on",
        grants: {
          manifestCapabilities: [cap],
          selinuxContextCapabilities: [cap],
          kotobaGrantCapabilities: [cap],
          greenCrossPolicyCapabilities: [cap],
          ownerOrSessionCapabilities: [cap],
        },
        requiresOwnerApproval: true,
        ownerApprovalVerified: false,
        statusArea: {
          readOnlyProjection: true,
          networkState: "egress-off",
          egressDefault: "off",
          batteryPct: 87,
          clockIsoUtc: "2026-12-15T00:00:00Z",
        },
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.1-neg-invalid-meiji-interaction-fsm-rejected", "ERR_MEIJI_INTERACTION_FSM_INVALID", () => {
      verifyMeijiLauncherAndDockDispatch({
        callerPackage: "network.awai.home",
        targetPackage: "network.itonami.app",
        targetBundleCid: sampleBundleCid,
        intentAction: "awai.intent.action.LAUNCH_MAIN",
        requiredCapability: "awai.cap.launcher.launch_app",
        grants: fullLauncherGrants,
        dockPinnedPackages: ["network.itonami.app"],
        interactionTransitions: [["IDLE", "ACTIVE"]],
        otehonLauncherFallback: false,
      });
    }),
  );

  return assembleSurfaceResult({
    surfaceId: "L9.1-awai-home-meiji-shell",
    layer: "L9",
    mappedScorecardRows: ["C1", "C7", "C8", "C9", "C10"],
    contractFamily: "meiji-shell-5way-grant-notification-settings-headless-protocol",
    artifactDigests,
    checks,
  });
}

export function runL94BrowserCssomDappLaunchContract(): UiShellSurfaceContractResult {
  const checks: UiShellVectorCheckResult[] = [];
  const artifactDigests: Record<string, string> = {};
  const dappPublisher = deriveDeterministicUiShellSigner("itonami-dapp-publisher-v1");
  const dappBundleCid = computeDagCborCidV1({
    schema: "itonami.dapp-bundle.v1",
    dappId: "network.itonami.manimani",
    webviewMajorVersion: 157,
  }).cid;

  checks.push(
    runPositiveCheck("L9.4-pos-strict-https-origin-and-tab-partition", () => {
      const res = verifyBrowserOriginAndNavigationPolicy({
        url: "https://itonami.cloud/workspace/manimani",
        tlsVersion: "1.3",
        tabPartitionOrigin: "https://itonami.cloud",
        cssomStylesheetOrigin: "https://itonami.cloud",
        domSnapshotText: "<main>Manimani Workspace Ready</main>",
        tabCount: 4,
        bookmarkCount: 12,
      });
      artifactDigests.httpsOriginPolicySha256 = res.navigationDigestSha256;
      return `Strict HTTPS TLS 1.3 origin '${res.normalizedOrigin}' + tab partition verified`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.4-pos-strict-csp-parser-no-unsafe-bypass", () => {
      const csp =
        "default-src 'none'; script-src 'self' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; connect-src 'self'";
      const res = parseAndVerifyStrictCspHeader(csp);
      artifactDigests.strictCspSha256 = res.cspSha256;
      return `Strict CSP verified (${Object.keys(res.directives).length} directives, zero unsafe-eval/unsafe-inline)`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.4-pos-sandboxed-file-picker-explicit-grant", () => {
      const res = verifySandboxedFilePickerContract({
        triggeredByUserGesture: true,
        allowedRootPrefix: "/user/documents",
        requestedPath: "/user/documents/receipt-20261215.json",
        explicitGrantPath: "/user/documents/receipt-20261215.json",
        explicitGrantMode: "read",
        requestedMode: "read",
        isSymlink: false,
        fileSizeBytes: 4096,
        maxFileSizeBytes: 10 * 1024 * 1024,
      });
      artifactDigests.filePickerGrantSha256 = res.grantDigestSha256;
      return `Sandboxed file-picker explicit read grant verified for ${res.canonicalPath}`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.4-pos-media-codec-headers-vp9-av1-opus-bounds", () => {
      const opus = verifyMediaCodecHeaderBounds({
        codec: "Opus",
        headerBytes: buildOpusHeadBytes({ channels: 2, preSkip: 312, inputSampleRate: 48000 }),
        declaredFrameBytes: 960,
      });
      const vp9 = verifyMediaCodecHeaderBounds({
        codec: "VP9",
        headerBytes: buildVp9KeyframeHeaderBytes({ profile: 0, width: 1920, height: 1080 }),
        declaredFrameBytes: 65536,
      });
      const av1 = verifyMediaCodecHeaderBounds({
        codec: "AV1",
        headerBytes: buildAv1SequenceHeaderObuBytes({
          seqProfile: 0,
          maxWidth: 3840,
          maxHeight: 2160,
          bitDepth: 10,
        }),
        declaredFrameBytes: 131072,
      });
      artifactDigests.opusHeaderSha256 = opus.headerSha256;
      artifactDigests.vp9HeaderSha256 = vp9.headerSha256;
      artifactDigests.av1HeaderSha256 = av1.headerSha256;
      return `Opus (48kHz/2ch), VP9 (1920x1080), and AV1 (3840x2160 10-bit) bitstream headers verified`;
    }),
  );

  checks.push(
    runPositiveCheck("L9.4-pos-dapp-launch-greencross-egress-off-zero-secret", () => {
      const launchUrl = `https://itonami.cloud/dapp/${dappBundleCid}`;
      const sig = signDappLaunchManifest("network.itonami.manimani", dappBundleCid, launchUrl, dappPublisher);
      const grants: FiveWayCapabilityGrants = {
        manifestCapabilities: ["awai.cap.dapp.launch"],
        selinuxContextCapabilities: ["awai.cap.dapp.launch"],
        kotobaGrantCapabilities: ["awai.cap.dapp.launch"],
        greenCrossPolicyCapabilities: ["awai.cap.dapp.launch"],
        ownerOrSessionCapabilities: ["awai.cap.dapp.launch"],
      };
      const res = verifyDappLaunchGreenCrossContract({
        dappId: "network.itonami.manimani",
        bundleCid: dappBundleCid,
        launchUrl,
        webviewMajorVersion: 157,
        egressMode: "off",
        egressReviewedByGreenCross: true,
        egressOwnerApproved: false,
        isolatedRendererProcess: true,
        siteIsolationEnabled: true,
        noAospRuntimeFallback: true,
        credentialCardPrivateKeyExportable: false,
        credentialCardInjectedIntoDom: false,
        domSnapshotText: "<section data-dapp='manimani'>Isolated WebView 157</section>",
        ipcPayloadText: '{"action":"ping","cidVerified":true}',
        grants,
        manifestSignatureBase64: sig,
        trustedPublisherSpkiDer: dappPublisher.spkiDer,
      });
      artifactDigests.dappLaunchSha256 = res.launchDigestSha256;
      return `WebView 157 dApp launch verified (${res.dappId}, egress=off, zero ADR-0093 leakage)`;
    }),
  );

  // Fail-closed negative controls for L9.4
  checks.push(
    runNegativeCheck("L9.4-neg-http-plaintext-downgrade-rejected", "ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN", () => {
      verifyBrowserOriginAndNavigationPolicy({
        url: "http://itonami.cloud/login",
        tlsVersion: "1.3",
        tabPartitionOrigin: "http://itonami.cloud",
        cssomStylesheetOrigin: "https://itonami.cloud",
        domSnapshotText: "<p>plaintext</p>",
        tabCount: 1,
        bookmarkCount: 0,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-csp-unsafe-eval-xss-bypass-rejected", "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN", () => {
      parseAndVerifyStrictCspHeader(
        "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      );
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-csp-unsafe-inline-xss-bypass-rejected", "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN", () => {
      parseAndVerifyStrictCspHeader(
        "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      );
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-file-picker-dotdot-traversal-rejected", "ERR_FILE_PICKER_PATH_TRAVERSAL", () => {
      verifySandboxedFilePickerContract({
        triggeredByUserGesture: true,
        allowedRootPrefix: "/user/documents",
        requestedPath: "/user/documents/../../etc/passwd",
        explicitGrantPath: "/user/documents/../../etc/passwd",
        explicitGrantMode: "read",
        requestedMode: "read",
        isSymlink: false,
        fileSizeBytes: 512,
        maxFileSizeBytes: 1024 * 1024,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-credential-card-secret-leaked-in-url-rejected", "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL", () => {
      verifyBrowserOriginAndNavigationPolicy({
        url: "https://itonami.cloud/dapp?token=cred_card_secret_deadbeef1234",
        tlsVersion: "1.3",
        tabPartitionOrigin: "https://itonami.cloud",
        cssomStylesheetOrigin: "https://itonami.cloud",
        domSnapshotText: "<p>ok</p>",
        tabCount: 1,
        bookmarkCount: 0,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-credential-card-secret-leaked-in-dom-rejected", "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL", () => {
      const launchUrl = `https://itonami.cloud/dapp/${dappBundleCid}`;
      const sig = signDappLaunchManifest("network.itonami.manimani", dappBundleCid, launchUrl, dappPublisher);
      const grants: FiveWayCapabilityGrants = {
        manifestCapabilities: ["awai.cap.dapp.launch"],
        selinuxContextCapabilities: ["awai.cap.dapp.launch"],
        kotobaGrantCapabilities: ["awai.cap.dapp.launch"],
        greenCrossPolicyCapabilities: ["awai.cap.dapp.launch"],
        ownerOrSessionCapabilities: ["awai.cap.dapp.launch"],
      };
      verifyDappLaunchGreenCrossContract({
        dappId: "network.itonami.manimani",
        bundleCid: dappBundleCid,
        launchUrl,
        webviewMajorVersion: 157,
        egressMode: "off",
        egressReviewedByGreenCross: true,
        egressOwnerApproved: false,
        isolatedRendererProcess: true,
        siteIsolationEnabled: true,
        noAospRuntimeFallback: true,
        credentialCardPrivateKeyExportable: false,
        credentialCardInjectedIntoDom: false,
        domSnapshotText: "<input value='awai_sk_leaked_key_999999' />",
        ipcPayloadText: "{}",
        grants,
        manifestSignatureBase64: sig,
        trustedPublisherSpkiDer: dappPublisher.spkiDer,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-dapp-unreviewed-greencross-egress-rejected", "ERR_GREEN_CROSS_EGRESS_FORBIDDEN", () => {
      const launchUrl = `https://itonami.cloud/dapp/${dappBundleCid}`;
      const sig = signDappLaunchManifest("network.itonami.manimani", dappBundleCid, launchUrl, dappPublisher);
      const grants: FiveWayCapabilityGrants = {
        manifestCapabilities: ["awai.cap.dapp.launch"],
        selinuxContextCapabilities: ["awai.cap.dapp.launch"],
        kotobaGrantCapabilities: ["awai.cap.dapp.launch"],
        greenCrossPolicyCapabilities: ["awai.cap.dapp.launch"],
        ownerOrSessionCapabilities: ["awai.cap.dapp.launch"],
      };
      verifyDappLaunchGreenCrossContract({
        dappId: "network.itonami.manimani",
        bundleCid: dappBundleCid,
        launchUrl,
        webviewMajorVersion: 157,
        egressMode: "unreviewed-on",
        egressReviewedByGreenCross: false,
        egressOwnerApproved: false,
        isolatedRendererProcess: true,
        siteIsolationEnabled: true,
        noAospRuntimeFallback: true,
        credentialCardPrivateKeyExportable: false,
        credentialCardInjectedIntoDom: false,
        domSnapshotText: "<main>ok</main>",
        ipcPayloadText: "{}",
        grants,
        manifestSignatureBase64: sig,
        trustedPublisherSpkiDer: dappPublisher.spkiDer,
      });
    }),
  );

  checks.push(
    runNegativeCheck("L9.4-neg-media-codec-vp9-oversized-dimensions-rejected", "ERR_MEDIA_DIMENSION_OUT_OF_BOUNDS", () => {
      verifyMediaCodecHeaderBounds({
        codec: "VP9",
        headerBytes: buildVp9KeyframeHeaderBytes({ profile: 0, width: 16384, height: 8640 }),
        declaredFrameBytes: 65536,
      });
    }),
  );

  return assembleSurfaceResult({
    surfaceId: "L9.4-browser-cssom-dapp-launch",
    layer: "L9",
    mappedScorecardRows: ["E1", "E2", "E3", "E4", "E5", "E6", "E7"],
    contractFamily: "browser-webview157-https-csp-filepicker-media-dapp-headless-protocol",
    artifactDigests,
    checks,
  });
}

// ---------------------------------------------------------------------------
// Canonical Payload Builder, Suite Orchestrator & Post-Seal Receipt Verifier
// ---------------------------------------------------------------------------

export function buildUiShellContractsCanonicalPayloadForCid(
  receipt: UiShellContractsPayload | UiShellContractsReceiptOutput,
): UiShellContractsPayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
    interactiveCuttlefishGuiVerified: receipt.interactiveCuttlefishGuiVerified,
    promotesToImplementedInOracleOrQemu: receipt.promotesToImplementedInOracleOrQemu,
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
    verifiedHeadlessSurfaceIds: receipt.verifiedHeadlessSurfaceIds,
    preservedRemainingGapSurfaceIds: receipt.preservedRemainingGapSurfaceIds,
    preservedPhysicalOnlySurfaceIds: receipt.preservedPhysicalOnlySurfaceIds,
    surfaceResults: receipt.surfaceResults,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function runLineageos24UiShellContractsVerification(
  options: RunUiShellContractsOptions = {},
): UiShellContractsReceiptOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode: "dry-run" | "seal" = options.dryRun ? "dry-run" : "seal";

  // Strict KOTOBA-296 anti-inflation & anti-conflation guards
  if (
    (options.requestedPhysicalScorePct !== undefined && options.requestedPhysicalScorePct !== 0) ||
    options.strictHardwareVerifiedOverride === true ||
    options.requiresOwnerPhysicalGateOverride === false
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "KOTOBA-296: Gate G headless protocol contracts must strictly enforce physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
    );
  }
  if (options.claimInteractiveCuttlefishGuiVerified === true || options.promoteToImplementedOverride === true) {
    throw new UiShellContractsVerifierError(
      "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
      "KOTOBA-296: headless protocol contract checks cannot claim interactiveCuttlefishGuiVerified=true or promote L7.2/L9.1/L9.4 into implementedInOracleOrQemu without live interactive Cuttlefish/QEMU GUI rendering.",
    );
  }

  const logicalSectorBytes = options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES;
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new UiShellContractsVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `4Kn / non-512e logical sector size (${logicalSectorBytes}) refused fail-closed; only 512e is permitted.`,
    );
  }

  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new UiShellContractsVerifierError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Retired Linux VM premise '${vmKind}' forbidden per ADR-0011; only awai-vm-android is permitted.`,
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

  const surfaceResults: UiShellSurfaceContractResult[] = [
    runL72InputKbdPointerImeJpContract(),
    runL91AwaiHomeMeijiShellContract(),
    runL94BrowserCssomDappLaunchContract(),
  ];

  const canonicalIds = new Set(CANONICAL_LINEAGE24_VERIFICATION_SURFACES.map((s) => s.id));
  const physicalOnlySet = new Set<string>(PHYSICAL_ONLY_SURFACE_IDS);
  const remainingGapSet = new Set<string>(REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS);

  for (const sr of surfaceResults) {
    if (!canonicalIds.has(sr.surfaceId) || !remainingGapSet.has(sr.surfaceId)) {
      throw new UiShellContractsVerifierError(
        "ERR_UNKNOWN_SURFACE_ID",
        `Surface '${sr.surfaceId}' is not one of the 3 canonical UI/Shell/WebView remaining gap surfaces.`,
      );
    }
    if (physicalOnlySet.has(sr.surfaceId)) {
      throw new UiShellContractsVerifierError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `KOTOBA-296: physical-only surface '${sr.surfaceId}' must never appear in Gate G.`,
      );
    }
    if (!sr.passed || sr.positiveCount === 0 || sr.negativeCount === 0) {
      throw new UiShellContractsVerifierError(
        "ERR_UI_SHELL_CONTRACT_FAILED",
        `Gate G headless protocol contract '${sr.surfaceId}' failed (${sr.passedCount}/${sr.totalCount}).`,
      );
    }
  }

  const totalPositiveChecks = surfaceResults.reduce((acc, s) => acc + s.positiveCount, 0);
  const totalNegativeChecks = surfaceResults.reduce((acc, s) => acc + s.negativeCount, 0);
  const totalChecksPassed = surfaceResults.reduce((acc, s) => acc + s.passedCount, 0);
  const totalChecks = surfaceResults.reduce((acc, s) => acc + s.totalCount, 0);

  const payload: UiShellContractsPayload = {
    schema: UI_SHELL_CONTRACTS_RECEIPT_SCHEMA,
    cidType: UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "headless-protocol-contract",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    interactiveCuttlefishGuiVerified: false,
    promotesToImplementedInOracleOrQemu: false,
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
    verifiedHeadlessSurfaceIds: [...UI_SHELL_HEADLESS_SURFACE_IDS],
    preservedRemainingGapSurfaceIds: [...REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS],
    preservedPhysicalOnlySurfaceIds: [...PHYSICAL_ONLY_SURFACE_IDS],
    surfaceResults,
    summary: {
      allHeadlessContractsPassed: true,
      headlessProtocolContractVerifiedCount: surfaceResults.length,
      interactiveCuttlefishGuiVerifiedCount: 0,
      promotesToImplementedInOracleOrQemu: false,
      preservedRemainingPreHardwareGapCount: REMAINING_PRE_HARDWARE_GAP_SURFACE_IDS.length,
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
    note: "Gate G deterministic headless protocol contracts for L7.2 (evdev/HID, UTF-8 editor, Japanese IME FSM), L9.1 (Awai Home Meiji 5-way grant launcher/notification/settings shell), and L9.4 (Browser/WebView 157 HTTPS/CSP/file-picker/VP9-AV1-Opus/Green-Cross dApp launch). Strictly anti-inflation (KOTOBA-296): headlessProtocolContractVerifiedCount=3, interactiveCuttlefishGuiVerified=false, promotesToImplementedInOracleOrQemu=false (surfaces stay honestly in remainingPreHardwareEngineeringGap at 28/3/5), physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
  };

  const { cid, sha256Hex: dagCborSha256, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const output: UiShellContractsReceiptOutput = {
    receiptCid: cid,
    receiptCidType: UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE,
    dagCborSha256,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertNoSecretMaterialInReceipt(output);
  return output;
}

export function verifyLineageos24UiShellContractsReceipt(
  receipt: UiShellContractsReceiptOutput,
  options: { repoRoot?: string } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  headlessProtocolContractVerifiedCount: number;
  interactiveCuttlefishGuiVerified: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== UI_SHELL_CONTRACTS_RECEIPT_SCHEMA) {
    throw new UiShellContractsVerifierError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${UI_SHELL_CONTRACTS_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  try {
    assertNoSecretMaterialInReceipt(receipt);
  } catch (err) {
    throw new UiShellContractsVerifierError(
      "ERR_RECEIPT_SECRET_LEAK",
      err instanceof Error ? err.message : String(err),
    );
  }

  if (
    receipt.evidenceLevel !== "headless-protocol-contract" ||
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.summary?.physicalScorePct !== 0 ||
    receipt.summary?.strictHardwareVerified !== false ||
    receipt.summary?.requiresOwnerPhysicalGate !== true
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "KOTOBA-296: Gate G receipt must enforce evidenceLevel='headless-protocol-contract', physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.",
    );
  }

  if (
    receipt.interactiveCuttlefishGuiVerified !== false ||
    receipt.promotesToImplementedInOracleOrQemu !== false ||
    receipt.summary?.interactiveCuttlefishGuiVerifiedCount !== 0 ||
    receipt.summary?.promotesToImplementedInOracleOrQemu !== false
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
      "KOTOBA-296: Gate G receipt must keep interactiveCuttlefishGuiVerified=false and promotesToImplementedInOracleOrQemu=false.",
    );
  }

  if (
    receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES ||
    receipt.physicalSectorBytes !== EXPECTED_PHYSICAL_SECTOR_BYTES ||
    receipt.reject4Kn !== true
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Gate G receipt must enforce 512e logical sectors.",
    );
  }

  if (
    receipt.vmKind !== "awai-vm-android" ||
    receipt.noLinuxVmPremise !== true ||
    isRetiredLinuxVmValue(receipt.vmKind)
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Gate G receipt violates ADR-0011 Android-VM-only rule.",
    );
  }

  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new UiShellContractsVerifierError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Gate G receipt violates Otehon non-fallback invariant.",
    );
  }

  // Recompute DAG-CBOR CIDv1
  const canonical = buildUiShellContractsCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Gate G receipt CID mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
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
    throw new UiShellContractsVerifierError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Gate G receipt crossVerification bindings do not match canonical repo manifest/profile/hardware.",
    );
  }

  // Verify all 3 headless UI/Shell/WebView surfaces
  const expectedSet = new Set<string>(UI_SHELL_HEADLESS_SURFACE_IDS);
  const seen = new Set<string>();
  if (
    !Array.isArray(receipt.surfaceResults) ||
    receipt.surfaceResults.length !== UI_SHELL_HEADLESS_SURFACE_IDS.length
  ) {
    throw new UiShellContractsVerifierError(
      "ERR_UI_SHELL_CONTRACT_INCOMPLETE",
      `Expected ${UI_SHELL_HEADLESS_SURFACE_IDS.length} Gate G surfaces; got ${Array.isArray(receipt.surfaceResults) ? receipt.surfaceResults.length : "invalid"}.`,
    );
  }
  for (const sr of receipt.surfaceResults) {
    if (!expectedSet.has(sr.surfaceId) || seen.has(sr.surfaceId)) {
      throw new UiShellContractsVerifierError(
        "ERR_UNKNOWN_SURFACE_ID",
        `Invalid or duplicate Gate G surface '${String(sr.surfaceId)}'.`,
      );
    }
    seen.add(sr.surfaceId);
    if (
      !sr.passed ||
      sr.positiveCount <= 0 ||
      sr.negativeCount <= 0 ||
      sr.passedCount !== sr.totalCount ||
      sr.headlessProtocolContractVerified !== true ||
      sr.interactiveCuttlefishGuiVerified !== false ||
      sr.gapVerifierChecksPassed !== true ||
      sr.promotesToImplementedInOracleOrQemu !== false ||
      sr.physicalScorePct !== 0 ||
      sr.strictHardwareVerified !== false ||
      sr.requiresOwnerPhysicalGate !== true
    ) {
      throw new UiShellContractsVerifierError(
        "ERR_UI_SHELL_CONTRACT_FAILED",
        `Gate G surface '${sr.surfaceId}' failed verification or KOTOBA-296 anti-inflation check.`,
      );
    }
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    headlessProtocolContractVerifiedCount: receipt.surfaceResults.length,
    interactiveCuttlefishGuiVerified: false,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseUiShellCliArgs(argv: string[]): ParsedUiShellCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new UiShellContractsVerifierError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host: ${token}.`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new UiShellContractsVerifierError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux VM premise forbidden (ADR-0011).",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val)) {
        throw new UiShellContractsVerifierError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}.`,
        );
      }
      if (val !== "awai-vm-android") {
        throw new UiShellContractsVerifierError("ERR_UNKNOWN_FLAG", `Unsupported --vm-kind=${val}.`);
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new UiShellContractsVerifierError(
        "ERR_SECTOR_SIZE_NOT_512E",
        "4Kn sector geometry refused fail-closed.",
      );
    }
    if (
      token === "--logical-sector-bytes" ||
      token.startsWith("--logical-sector-bytes=") ||
      token === "--sector-size" ||
      token.startsWith("--sector-size=")
    ) {
      const raw = token.includes("=") ? token.slice(token.indexOf("=") + 1) : (argv[i + 1] ?? "");
      if (Number(raw) !== EXPECTED_LOGICAL_SECTOR_BYTES) {
        throw new UiShellContractsVerifierError(
          "ERR_SECTOR_SIZE_NOT_512E",
          `Rejected logical sector size '${raw}'.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new UiShellContractsVerifierError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon runtime fallback forbidden.",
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
      throw new UiShellContractsVerifierError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 physical gate bypass forbidden.",
      );
    }
    if (
      token === "--promote-to-implemented" ||
      token.startsWith("--promote-to-implemented=") ||
      token === "--claim-cuttlefish-gui-verified" ||
      token.startsWith("--claim-cuttlefish-gui-verified=")
    ) {
      throw new UiShellContractsVerifierError(
        "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
        "KOTOBA-296 forbids promoting headless protocol contracts into implementedInOracleOrQemu without live interactive Cuttlefish/QEMU GUI rendering.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=") ? token.slice("--physical-score-pct=".length) : (argv[i + 1] ?? "");
      if (!Number.isFinite(Number(raw)) || Number(raw) !== 0) {
        throw new UiShellContractsVerifierError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}.`,
        );
      }
    }
    if (token === "--allow-egress" || token.startsWith("--allow-egress=")) {
      throw new UiShellContractsVerifierError(
        "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
        "Green-Cross requires egress='off'.",
      );
    }
    if (token === "--export-private-key" || token.startsWith("--export-private-key=")) {
      throw new UiShellContractsVerifierError(
        "ERR_ADR0093_KEY_EXPORT_FORBIDDEN",
        "ADR-0093 forbids exporting private keys.",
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
        "vm-kind": { type: "string" },
        "logical-sector-bytes": { type: "string" },
        "sector-size": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    throw new UiShellContractsVerifierError(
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

export function runUiShellContractsCli(
  argv: string[],
  options: Omit<RunUiShellContractsOptions, "dryRun"> = {},
):
  | UiShellContractsReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      headlessProtocolContractVerifiedCount: number;
      interactiveCuttlefishGuiVerified: false;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    } {
  const cli = parseUiShellCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    try {
      assertNoSecretMaterialInReceipt(raw);
    } catch (err) {
      throw new UiShellContractsVerifierError(
        "ERR_RECEIPT_SECRET_LEAK",
        err instanceof Error ? err.message : String(err),
      );
    }
    const parsed = JSON.parse(raw) as UiShellContractsReceiptOutput;
    return verifyLineageos24UiShellContractsReceipt(parsed, { repoRoot });
  }

  const output = runLineageos24UiShellContractsVerification({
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
    const result = runUiShellContractsCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof UiShellContractsVerifierError) {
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
