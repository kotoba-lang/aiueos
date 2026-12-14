import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

export type HarnessMode = "validate-only" | "validate-and-execute";
export type GadProbeMode = "auto" | "skip";
export type OracleStatus =
  | "dry-run-not-probed"
  | "skipped-unverified"
  | "offline-unverified"
  | "online-observed";

export class HarnessGuardError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "HarnessGuardError";
    this.code = code;
  }
}

export interface ParsedCliOptions {
  mode: HarnessMode;
  gadProbe: GadProbeMode;
  vmKind: "awai-vm-android";
  outPath: string | null;
}

export interface ProfileCharterCheck {
  path: string;
  sha256: string;
  pureKotobaSForm: boolean;
  otehonFallbackForbidden: boolean;
  linuxVmPremiseForbidden: boolean;
  qemuConflationForbidden: boolean;
  pinnedBaselineCommit: string;
  pinnedProjectCount: number;
  passed: boolean;
  violations: string[];
}

export interface SanitizedAndroidProps {
  release: string | null;
  sdk: string | null;
  codename: string | null;
  cpuAbi: string | null;
  avbVersion: string | null;
  slotSuffix: string | null;
  hardware: string | null;
  selinuxEnforce: string | null;
  serviceListLines: number | null;
  serviceCount: number | null;
}

export interface GadProbeResult {
  hostAlias: "gad";
  hostIp: "100.82.98.110";
  vmKind: "awai-vm-android";
  probeExecuted: boolean;
  sshReachable: boolean;
  kvmReady: boolean;
  cuttlefishProcessesDetected: boolean;
  adbOnlineDeviceCount: number;
  cuttlefishOnline: boolean;
  oracleStatus: OracleStatus;
  devicePassCounted: false;
  ctsScoreCounted: false;
  props: SanitizedAndroidProps | null;
  note: string;
}

export interface VectorCaseResult {
  caseId: string;
  kind: "positive" | "negative";
  passed: boolean;
  expectedDecision: "admit" | "refuse";
  actualDecision: "admit" | "refuse";
  errorCode: string | null;
  detail: string;
}

export interface VectorFamilyResult {
  familyId: string;
  title: string;
  passed: boolean;
  cases: VectorCaseResult[];
}

export interface CanonicalReceiptPayload {
  schema: "aiueos.compat-oracle-receipt.v1";
  cidType: ":cid/compat-oracle-receipt";
  epic: "KOTOBA-1045";
  tracks: ["KOTOBA-1051", "KOTOBA-1052"];
  verificationRule: "KOTOBA-296";
  mode: HarnessMode;
  vmKind: "awai-vm-android";
  otehonBaseline: {
    repository: "network-awai/awai-os";
    lineageosVersion: "24.0";
    androidVersion: "17";
    commit: "913c6baa";
    projectCount: 1264;
  };
  invariants: {
    otehonRuntimeFallback: false;
    linuxVmPremiseAllowed: false;
    countQemuAsCts: false;
    unverifiedEqualsUnachieved: true;
    secretsIncluded: false;
  };
  profileCharter: ProfileCharterCheck;
  gadOracle: GadProbeResult;
  goldenVectors: {
    allPassed: boolean;
    familyCount: number;
    caseCount: number;
    passedCaseCount: number;
    families: VectorFamilyResult[];
  };
}

export interface HarnessOutput {
  receiptCid: string;
  receiptCidType: ":cid/compat-oracle-receipt";
  dagCborSha256: string;
  dagCborByteLength: number;
  payload: CanonicalReceiptPayload;
}

export interface RunHarnessOptions {
  repoRoot?: string;
  probeGadFn?: () => GadProbeResult;
}

// ---------------------------------------------------------------------------
// Strict RFC 8949 / IPLD DAG-CBOR encoder & CIDv1 (base32 `b...`)
// ---------------------------------------------------------------------------

export type DagCborValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | DagCborValue[]
  | { [key: string]: DagCborValue };

function encodeUintHeader(majorType: number, value: bigint): Uint8Array {
  if (value < 0n) {
    throw new RangeError("CBOR unsigned argument cannot be negative");
  }
  const mt = majorType << 5;
  if (value < 24n) {
    return Uint8Array.of(mt | Number(value));
  }
  if (value <= 0xffn) {
    return Uint8Array.of(mt | 24, Number(value));
  }
  if (value <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = mt | 25;
    out[1] = Number((value >> 8n) & 0xffn);
    out[2] = Number(value & 0xffn);
    return out;
  }
  if (value <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = mt | 26;
    out[1] = Number((value >> 24n) & 0xffn);
    out[2] = Number((value >> 16n) & 0xffn);
    out[3] = Number((value >> 8n) & 0xffn);
    out[4] = Number(value & 0xffn);
    return out;
  }
  if (value <= 0xffffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = mt | 27;
    for (let i = 0; i < 8; i++) {
      out[8 - i] = Number((value >> BigInt(i * 8)) & 0xffn);
    }
    return out;
  }
  throw new RangeError("CBOR integer exceeds uint64 range");
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const min = Math.min(a.length, b.length);
  for (let i = 0; i < min; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function encodeDagCbor(value: DagCborValue): Uint8Array {
  if (value === null) {
    return Uint8Array.of(0xf6);
  }
  if (typeof value === "boolean") {
    return Uint8Array.of(value ? 0xf5 : 0xf4);
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      return encodeUintHeader(0, value);
    }
    return encodeUintHeader(1, -1n - value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError("DAG-CBOR forbids NaN and Infinity");
    }
    if (Number.isInteger(value) && Number.isSafeInteger(value)) {
      const bi = BigInt(value);
      return bi >= 0n ? encodeUintHeader(0, bi) : encodeUintHeader(1, -1n - bi);
    }
    const buf = new Uint8Array(9);
    buf[0] = 0xfb;
    const dv = new DataView(buf.buffer);
    dv.setFloat64(1, value, false);
    return buf;
  }
  if (typeof value === "string") {
    const utf8 = Buffer.from(value, "utf8");
    return concatBytes([encodeUintHeader(3, BigInt(utf8.length)), utf8]);
  }
  if (value instanceof Uint8Array) {
    return concatBytes([encodeUintHeader(2, BigInt(value.length)), value]);
  }
  if (Array.isArray(value)) {
    const parts: Uint8Array[] = [encodeUintHeader(4, BigInt(value.length))];
    for (const item of value) {
      parts.push(encodeDagCbor(item));
    }
    return concatBytes(parts);
  }
  if (typeof value === "object") {
    const keys = Object.keys(value);
    const encodedEntries = keys.map((k) => ({
      keyBytes: encodeDagCbor(k),
      valBytes: encodeDagCbor(value[k]),
    }));
    // RFC 8949 Section 4.2.1 + IPLD DAG-CBOR canonical map key sort:
    // bytewise lexicographic order of CBOR-encoded keys.
    encodedEntries.sort((a, b) => compareBytes(a.keyBytes, b.keyBytes));
    const parts: Uint8Array[] = [encodeUintHeader(5, BigInt(encodedEntries.length))];
    for (const entry of encodedEntries) {
      parts.push(entry.keyBytes, entry.valBytes);
    }
    return concatBytes(parts);
  }
  throw new TypeError(`Unsupported DAG-CBOR value type: ${typeof value}`);
}

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

export function encodeBase32LowerNoPad(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function computeDagCborCidV1(payload: DagCborValue): {
  cid: string;
  sha256Hex: string;
  cborBytes: Uint8Array;
} {
  const cborBytes = encodeDagCbor(payload);
  const digest = createHash("sha256").update(cborBytes).digest();
  // CIDv1: version=0x01, codec=dag-cbor(0x71), multihash=sha2-256(0x12), len=32(0x20)
  const cidBytes = new Uint8Array(4 + digest.length);
  cidBytes[0] = 0x01;
  cidBytes[1] = 0x71;
  cidBytes[2] = 0x12;
  cidBytes[3] = 0x20;
  cidBytes.set(digest, 4);
  const cid = `b${encodeBase32LowerNoPad(cidBytes)}`;
  return {
    cid,
    sha256Hex: digest.toString("hex"),
    cborBytes,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parsing
// ---------------------------------------------------------------------------

export function parseCliArgs(argv: string[]): ParsedCliOptions {
  // Pre-scan prohibited flags fail-closed before parseArgs so every form
  // (--flag, --flag=val, etc.) yields the exact canonical error code.
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new HarnessGuardError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Linux guest VM premises (awai-vm-linux / Lima Linux) are retired; only awai-vm-android is permitted.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const value = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (value === "awai-vm-linux" || value.toLowerCase().includes("linux")) {
        throw new HarnessGuardError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${value}: Linux guest VMs are retired; only awai-vm-android is permitted.`,
        );
      }
      if (value !== "awai-vm-android") {
        throw new HarnessGuardError(
          "ERR_INVALID_VM_KIND",
          `Unsupported --vm-kind=${value}; only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new HarnessGuardError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (network-awai/awai-os) is a differential oracle only and is strictly forbidden as an AIUEOS runtime fallback (AGENTS.md / ADR-0026 D18).",
      );
    }
    if (token === "--count-qemu-as-cts" || token.startsWith("--count-qemu-as-cts=")) {
      throw new HarnessGuardError(
        "ERR_QEMU_CONFLATED_WITH_CTS",
        "KOTOBA-296 strictly forbids counting QEMU/host progress toward real-device or CTS/VTS compatibility scores.",
      );
    }
    if (token === "--no-receipt" || token.startsWith("--no-receipt=")) {
      throw new HarnessGuardError(
        "ERR_RECEIPT_REQUIRED",
        "Every differential oracle run must emit a deterministic :cid/compat-oracle-receipt.",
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
        mode: { type: "string" },
        "gad-probe": { type: "string" },
        "vm-kind": { type: "string" },
        out: { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new HarnessGuardError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode = parsed.values.mode ?? "validate-only";
  if (rawMode !== "validate-only" && rawMode !== "validate-and-execute") {
    throw new HarnessGuardError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode=${String(rawMode)}; expected 'validate-only' or 'validate-and-execute'.`,
    );
  }

  const rawGadProbe =
    parsed.values["gad-probe"] ?? (rawMode === "validate-and-execute" ? "auto" : "skip");
  if (rawGadProbe !== "auto" && rawGadProbe !== "skip") {
    throw new HarnessGuardError(
      "ERR_INVALID_GAD_PROBE",
      `Unsupported --gad-probe=${String(rawGadProbe)}; expected 'auto' or 'skip'.`,
    );
  }

  const outPath = typeof parsed.values.out === "string" ? parsed.values.out : null;
  return {
    mode: rawMode,
    gadProbe: rawGadProbe,
    vmKind: "awai-vm-android",
    outPath,
  };
}

// ---------------------------------------------------------------------------
// Profile Charter Validator
// ---------------------------------------------------------------------------

export function validateProfileCharter(repoRoot: string): ProfileCharterCheck {
  const relPath = "distributions/aosp-compat/profile.kotoba";
  const fullPath = resolve(repoRoot, relPath);
  const content = readFileSync(fullPath, "utf8");
  const sha256 = createHash("sha256").update(content, "utf8").digest("hex");

  // Strip semicolon comments before checking syntax invariants, and strip
  // double-quoted string contents when checking for unquoted reader macros / host interop.
  const codeOnly = content
    .split("\n")
    .map((line) => line.replace(/;.*$/, ""))
    .join("\n");
  const codeWithoutStrings = codeOnly.replace(/"(?:\\.|[^"\\])*"/g, '""');

  const violations: string[] = [];

  const hasEdnTagOrReaderMacro = /#(?:inst|uuid|\{|_|\^|'|\(|[A-Za-z])/.test(codeWithoutStrings);
  const hasHostInterop = /\(\.[A-Za-z]|[A-Z][A-Za-z0-9_]*\/[A-Za-z]/.test(codeWithoutStrings);
  const pureKotobaSForm = !hasEdnTagOrReaderMacro && !hasHostInterop;
  if (!pureKotobaSForm) {
    violations.push("profile.kotoba contains EDN tags, reader macros, or host interop");
  }

  const otehonFallbackForbidden =
    /:otehon-runtime-fallback\s+false/.test(codeOnly) &&
    /:otehon-release-route\s+false/.test(codeOnly);
  if (!otehonFallbackForbidden) {
    violations.push("profile.kotoba missing strict otehon non-fallback declarations");
  }

  const linuxVmPremiseForbidden =
    /:vm-kind\s+:awai-vm-android/.test(codeOnly) &&
    /:allow-linux-vm-premise\s+false/.test(codeOnly);
  if (!linuxVmPremiseForbidden) {
    violations.push("profile.kotoba missing Android OS VM only declaration");
  }

  const qemuConflationForbidden =
    /:count-qemu-as-cts\s+false/.test(codeOnly) &&
    /:unverified-equals-unachieved\s+true/.test(codeOnly);
  if (!qemuConflationForbidden) {
    violations.push("profile.kotoba missing KOTOBA-296 verification separation declarations");
  }

  const commitMatch = codeOnly.match(/:manifest-commit\s+"([^"]+)"/);
  const pinnedBaselineCommit = commitMatch ? commitMatch[1] : "";
  if (pinnedBaselineCommit !== "913c6baa") {
    violations.push(`unexpected pinned manifest commit: ${pinnedBaselineCommit || "missing"}`);
  }

  const projectCountMatch = codeOnly.match(/:project-count\s+(\d+)/);
  const pinnedProjectCount = projectCountMatch ? Number(projectCountMatch[1]) : 0;
  if (pinnedProjectCount !== 1264) {
    violations.push(`unexpected pinned project count: ${pinnedProjectCount}`);
  }

  return {
    path: relPath,
    sha256,
    pureKotobaSForm,
    otehonFallbackForbidden,
    linuxVmPremiseForbidden,
    qemuConflationForbidden,
    pinnedBaselineCommit,
    pinnedProjectCount,
    passed: violations.length === 0,
    violations,
  };
}

// ---------------------------------------------------------------------------
// Probe 1 — Live Bare-Metal `gad` Android OS VM (Awai OS Cuttlefish) Check
// ---------------------------------------------------------------------------

export function parseGadProbeStdout(stdout: string): GadProbeResult {
  const kv = new Map<string, string>();
  for (const rawLine of stdout.split(/\r?\n/)) {
    const idx = rawLine.indexOf("=");
    if (idx <= 0) continue;
    const key = rawLine.slice(0, idx).trim();
    const val = rawLine.slice(idx + 1).trim();
    kv.set(key, val);
  }

  const kvmReady = kv.get("kvm_rw") === "true";
  const cuttlefishProcessesDetected = kv.get("cf_proc") === "true";
  const adbOnlineDeviceCount = Number.parseInt(kv.get("adb_online_count") ?? "0", 10) || 0;

  const release = kv.get("prop_release") || null;
  const sdk = kv.get("prop_sdk") || null;
  const codename = kv.get("prop_codename") || null;
  const cpuAbi = kv.get("prop_abi") || null;
  const avbVersion = kv.get("prop_avb") || null;
  const slotSuffix = kv.get("prop_slot") || null;
  const hardware = kv.get("prop_hardware") || null;
  const selinuxEnforce = kv.get("prop_enforce") || null;

  const rawLinesStr = kv.get("prop_service_lines") ?? "";
  const serviceListLines = /^\d+$/.test(rawLinesStr) ? Number.parseInt(rawLinesStr, 10) : null;
  const rawCountStr = kv.get("prop_service_count") ?? "";
  const serviceCount = /^\d+$/.test(rawCountStr)
    ? Number.parseInt(rawCountStr, 10)
    : serviceListLines !== null && serviceListLines > 0
      ? serviceListLines - 1
      : null;

  const hasCoreProps = Boolean(release && sdk && cpuAbi);
  const cuttlefishOnline = kvmReady && cuttlefishProcessesDetected && adbOnlineDeviceCount > 0 && hasCoreProps;

  if (!cuttlefishOnline) {
    return {
      hostAlias: "gad",
      hostIp: "100.82.98.110",
      vmKind: "awai-vm-android",
      probeExecuted: true,
      sshReachable: true,
      kvmReady,
      cuttlefishProcessesDetected,
      adbOnlineDeviceCount,
      cuttlefishOnline: false,
      oracleStatus: "offline-unverified",
      devicePassCounted: false,
      ctsScoreCounted: false,
      props: null,
      note: kvmReady
        ? "gad /dev/kvm is ready, but no live Android 17 Cuttlefish adb oracle is currently online; recorded offline-unverified per KOTOBA-296."
        : "gad /dev/kvm is not ready or Cuttlefish is offline; recorded offline-unverified per KOTOBA-296.",
    };
  }

  return {
    hostAlias: "gad",
    hostIp: "100.82.98.110",
    vmKind: "awai-vm-android",
    probeExecuted: true,
    sshReachable: true,
    kvmReady,
    cuttlefishProcessesDetected,
    adbOnlineDeviceCount,
    cuttlefishOnline: true,
    oracleStatus: "online-observed",
    devicePassCounted: false,
    ctsScoreCounted: false,
    props: {
      release,
      sdk,
      codename,
      cpuAbi,
      avbVersion,
      slotSuffix,
      hardware,
      selinuxEnforce,
      serviceListLines,
      serviceCount,
    },
    note: "Live read-only Awai OS Android 17 Cuttlefish oracle props observed on bare-metal KVM gad (non-secret props only; does not count as real-device CTS pass per KOTOBA-296).",
  };
}

export function probeLiveGadOracle(): GadProbeResult {
  // Single-line read-only remote probe; never prints adb serials, MACs, or secrets.
  const remoteCmd = [
    "if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then echo kvm_rw=true; else echo kvm_rw=false; fi;",
    "if pgrep -f 'run_cvd|launch_cvd|crosvm' >/dev/null 2>&1; then echo cf_proc=true; else echo cf_proc=false; fi;",
    "if command -v adb >/dev/null 2>&1; then",
    "  ONLINE=$(adb devices -l 2>/dev/null | awk 'NR>1 && $2==\"device\" {print $0}');",
    "  COUNT=$(printf '%s\\n' \"$ONLINE\" | awk 'NF>0 {c++} END {print c+0}');",
    "  echo adb_online_count=$COUNT;",
    "  SERIAL=$(printf '%s\\n' \"$ONLINE\" | awk '$0 ~ /(127\\.0\\.0\\.1:6520|0\\.0\\.0\\.0:6520|awai|Generic_x86_64|vsoc)/ {print $1; exit}');",
    "  if [ -z \"$SERIAL\" ]; then SERIAL=$(printf '%s\\n' \"$ONLINE\" | awk 'NF>0 {print $1; exit}'); fi;",
    "  if [ -n \"$SERIAL\" ]; then",
    "    echo prop_release=$(adb -s \"$SERIAL\" shell getprop ro.build.version.release 2>/dev/null | tr -d '\\r');",
    "    echo prop_sdk=$(adb -s \"$SERIAL\" shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\\r');",
    "    echo prop_codename=$(adb -s \"$SERIAL\" shell getprop ro.build.version.codename 2>/dev/null | tr -d '\\r');",
    "    echo prop_abi=$(adb -s \"$SERIAL\" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\\r');",
    "    echo prop_avb=$(adb -s \"$SERIAL\" shell getprop ro.boot.avb_version 2>/dev/null | tr -d '\\r');",
    "    echo prop_slot=$(adb -s \"$SERIAL\" shell getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\\r');",
    "    echo prop_hardware=$(adb -s \"$SERIAL\" shell getprop ro.hardware 2>/dev/null | tr -d '\\r');",
    "    echo prop_enforce=$(adb -s \"$SERIAL\" shell getenforce 2>/dev/null | tr -d '\\r');",
    "    SVC_OUT=$(adb -s \"$SERIAL\" shell service list 2>/dev/null | tr -d '\\r');",
    "    echo prop_service_lines=$(printf '%s\\n' \"$SVC_OUT\" | wc -l | tr -d ' ');",
    "    echo prop_service_count=$(printf '%s\\n' \"$SVC_OUT\" | awk 'NR==1 && $1==\"Found\" {print $2}');",
    "  fi;",
    "else",
    "  echo adb_online_count=0;",
    "fi",
  ].join(" ");

  try {
    const stdout = execFileSync(
      "ssh",
      ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "gad", remoteCmd],
      { encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"] },
    );
    return parseGadProbeStdout(stdout);
  } catch {
    return {
      hostAlias: "gad",
      hostIp: "100.82.98.110",
      vmKind: "awai-vm-android",
      probeExecuted: true,
      sshReachable: false,
      kvmReady: false,
      cuttlefishProcessesDetected: false,
      adbOnlineDeviceCount: 0,
      cuttlefishOnline: false,
      oracleStatus: "offline-unverified",
      devicePassCounted: false,
      ctsScoreCounted: false,
      props: null,
      note: "SSH probe to bare-metal KVM gad failed or timed out; recorded offline-unverified per KOTOBA-296.",
    };
  }
}

// ---------------------------------------------------------------------------
// Probe 2 — Deterministic Golden Differential Vector Verifiers (6 Families)
// ---------------------------------------------------------------------------

// --- Family 1: AVB 2.0 vbmeta Header & Anti-Rollback ---

export interface AvbHeaderInput {
  magic: string;
  majorVersion: number;
  minorVersion: number;
  authBlockSize: bigint;
  auxBlockSize: bigint;
  algorithmType: number;
  rollbackIndex: bigint;
  flags: number;
  rollbackIndexLocation: number;
}

export function buildAvbVbmetaHeader(input: AvbHeaderInput): Uint8Array {
  const buf = new Uint8Array(256);
  const dv = new DataView(buf.buffer);
  const magicBytes = Buffer.from(input.magic, "ascii");
  buf.set(magicBytes.subarray(0, 4), 0);
  dv.setUint32(4, input.majorVersion, false);
  dv.setUint32(8, input.minorVersion, false);
  dv.setBigUint64(12, input.authBlockSize, false);
  dv.setBigUint64(20, input.auxBlockSize, false);
  dv.setUint32(28, input.algorithmType, false);
  dv.setBigUint64(112, input.rollbackIndex, false);
  dv.setUint32(120, input.flags, false);
  dv.setUint32(124, input.rollbackIndexLocation, false);
  return buf;
}

export function verifyAvbVbmetaHeader(
  headerBytes: Uint8Array,
  minRollbackIndex: bigint,
): { ok: true; rollbackIndex: bigint } | { ok: false; errorCode: string; detail: string } {
  if (headerBytes.length < 256) {
    return { ok: false, errorCode: "ERR_AVB_HEADER_TOO_SHORT", detail: "vbmeta header < 256 bytes" };
  }
  const magic = Buffer.from(headerBytes.subarray(0, 4)).toString("ascii");
  if (magic !== "AVB0") {
    return {
      ok: false,
      errorCode: "ERR_AVB_INVALID_MAGIC",
      detail: `expected AVB0 magic, got ${JSON.stringify(magic)}`,
    };
  }
  const dv = new DataView(headerBytes.buffer, headerBytes.byteOffset, headerBytes.byteLength);
  const major = dv.getUint32(4, false);
  const authSize = dv.getBigUint64(12, false);
  const auxSize = dv.getBigUint64(20, false);
  const algorithmType = dv.getUint32(28, false);
  const rollbackIndex = dv.getBigUint64(112, false);
  const flags = dv.getUint32(120, false);

  if (major !== 1) {
    return { ok: false, errorCode: "ERR_AVB_UNSUPPORTED_MAJOR", detail: `major=${major}` };
  }
  if (authSize % 64n !== 0n || auxSize % 64n !== 0n) {
    return { ok: false, errorCode: "ERR_AVB_UNALIGNED_BLOCKS", detail: "block sizes must be 64-byte aligned" };
  }
  if (algorithmType === 0) {
    return { ok: false, errorCode: "ERR_AVB_UNSIGNED_IMAGE", detail: "algorithm_type=NONE rejected" };
  }
  if ((flags & 0x02) !== 0) {
    return {
      ok: false,
      errorCode: "ERR_AVB_VERIFICATION_DISABLED",
      detail: "AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED must be 0",
    };
  }
  if (rollbackIndex < minRollbackIndex) {
    return {
      ok: false,
      errorCode: "ERR_AVB_ROLLBACK_DOWNGRADE",
      detail: `rollback_index ${rollbackIndex} < stored minimum ${minRollbackIndex}`,
    };
  }
  return { ok: true, rollbackIndex };
}

// --- Family 2: A/B boot_control Active Slot Selection & Fallback ---

export interface BootSlotState {
  slot: "_a" | "_b";
  priority: number;
  triesRemaining: number;
  successfulBoot: boolean;
  verityCorrupted: boolean;
}

export function selectActiveBootSlot(
  slots: [BootSlotState, BootSlotState],
):
  | { ok: true; selectedSlot: "_a" | "_b"; fallbackTriggered: boolean }
  | { ok: false; errorCode: string; detail: string } {
  const ordered = [...slots].sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    return a.slot === "_a" ? -1 : 1;
  });

  const isBootable = (s: BootSlotState): boolean =>
    !s.verityCorrupted && s.priority > 0 && (s.successfulBoot || s.triesRemaining > 0);

  const primary = ordered[0];
  if (isBootable(primary)) {
    return { ok: true, selectedSlot: primary.slot, fallbackTriggered: false };
  }
  const secondary = ordered[1];
  if (isBootable(secondary)) {
    return { ok: true, selectedSlot: secondary.slot, fallbackTriggered: true };
  }
  return {
    ok: false,
    errorCode: "ERR_NO_BOOTABLE_SLOT",
    detail: "neither _a nor _b has tries_remaining > 0 or successful_boot = true",
  };
}

// --- Family 3: Linux/GKI Dual-ISA Syscall W^X & Capability Gating ---

export type GuestIsa = "x86_64" | "aarch64";

export const PROT_READ = 0x1;
export const PROT_WRITE = 0x2;
export const PROT_EXEC = 0x4;

export const ERRNO_EPERM = -1;
export const ERRNO_EACCES = -13;
export const ERRNO_ENOSYS = -38;

export interface SyscallGateRequest {
  isa: GuestIsa;
  syscallNr: number;
  prot?: number;
  grantedCaps: ReadonlySet<string>;
}

const SYSCALL_TABLE: Record<GuestIsa, Record<number, { name: string; requiredCap: string | null }>> = {
  x86_64: {
    9: { name: "mmap", requiredCap: "mem/anon-map" },
    10: { name: "mprotect", requiredCap: "mem/protect" },
    165: { name: "mount", requiredCap: "fs/mount-privileged" },
  },
  aarch64: {
    222: { name: "mmap", requiredCap: "mem/anon-map" },
    226: { name: "mprotect", requiredCap: "mem/protect" },
    40: { name: "mount", requiredCap: "fs/mount-privileged" },
  },
};

export function evaluateGkiSyscallGate(req: SyscallGateRequest): {
  ok: boolean;
  retval: number;
  errorCode: string | null;
  detail: string;
} {
  const entry = SYSCALL_TABLE[req.isa][req.syscallNr];
  if (!entry) {
    return {
      ok: false,
      retval: ERRNO_ENOSYS,
      errorCode: "ERR_SYSCALL_ENOSYS",
      detail: `${req.isa} syscall ${req.syscallNr} not allowed -> -ENOSYS (${ERRNO_ENOSYS})`,
    };
  }
  if (entry.name === "mmap" || entry.name === "mprotect") {
    const prot = req.prot ?? 0;
    if ((prot & (PROT_WRITE | PROT_EXEC)) === (PROT_WRITE | PROT_EXEC)) {
      return {
        ok: false,
        retval: ERRNO_EACCES,
        errorCode: "ERR_SYSCALL_WX_EACCES",
        detail: `${req.isa} ${entry.name}(PROT_WRITE|PROT_EXEC) refused -> -EACCES (${ERRNO_EACCES})`,
      };
    }
  }
  if (entry.requiredCap && !req.grantedCaps.has(entry.requiredCap)) {
    return {
      ok: false,
      retval: ERRNO_EPERM,
      errorCode: "ERR_SYSCALL_CAP_EPERM",
      detail: `${req.isa} ${entry.name} missing capability ${entry.requiredCap} -> -EPERM (${ERRNO_EPERM})`,
    };
  }
  return {
    ok: true,
    retval: 0,
    errorCode: null,
    detail: `${req.isa} ${entry.name} admitted`,
  };
}

// --- Family 4: Binder Parcel Header + SELinux -> kotoba.grant + Credential Cards ---

export function buildBinderParcelHeader(
  interfaceToken: string,
  strictModePolicy = 0,
  workSourceUid = 0xffffffff,
  txCode = 1,
): Uint8Array {
  const utf16Units = interfaceToken.length;
  // Parcel header: strictMode(4) + workSourceUid(4) + txCode(4) + strLen(4) + utf16(2*(len+1)) padded to 4 bytes
  const rawStrBytes = (utf16Units + 1) * 2;
  const paddedStrBytes = (rawStrBytes + 3) & ~3;
  const buf = new Uint8Array(16 + paddedStrBytes);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, strictModePolicy, true);
  dv.setUint32(4, workSourceUid, true);
  dv.setUint32(8, txCode, true);
  dv.setUint32(12, utf16Units, true);
  for (let i = 0; i < utf16Units; i++) {
    dv.setUint16(16 + i * 2, interfaceToken.charCodeAt(i), true);
  }
  dv.setUint16(16 + utf16Units * 2, 0, true);
  return buf;
}

export interface BinderSecurityRequest {
  parcelBytes: Uint8Array;
  expectedInterfaceToken: string;
  action: string;
  selinuxAllowed: ReadonlySet<string>;
  kotobaGrantAllowed: ReadonlySet<string>;
}

const FORBIDDEN_CREDENTIAL_EXPORT_ACTIONS = new Set<string>([
  "credential-card/export-private-key",
  "keymint/export-raw-secret",
  "keystore/dump-private-material",
]);

export function evaluateBinderAndGrantSecurity(req: BinderSecurityRequest): {
  ok: boolean;
  errorCode: string | null;
  detail: string;
} {
  if (req.parcelBytes.length < 16 || req.parcelBytes.length % 4 !== 0) {
    return {
      ok: false,
      errorCode: "ERR_BINDER_INVALID_PARCEL",
      detail: "Binder parcel header must be >= 16 bytes and 4-byte aligned",
    };
  }
  const dv = new DataView(
    req.parcelBytes.buffer,
    req.parcelBytes.byteOffset,
    req.parcelBytes.byteLength,
  );
  const strLen = dv.getUint32(12, true);
  const expectedMinLen = 16 + (((strLen + 1) * 2 + 3) & ~3);
  if (req.parcelBytes.length < expectedMinLen) {
    return {
      ok: false,
      errorCode: "ERR_BINDER_TRUNCATED_TOKEN",
      detail: `parcel length ${req.parcelBytes.length} < expected ${expectedMinLen}`,
    };
  }
  let token = "";
  for (let i = 0; i < strLen; i++) {
    token += String.fromCharCode(dv.getUint16(16 + i * 2, true));
  }
  if (token !== req.expectedInterfaceToken) {
    return {
      ok: false,
      errorCode: "ERR_BINDER_TOKEN_MISMATCH",
      detail: `expected token ${req.expectedInterfaceToken}, got ${token}`,
    };
  }

  // ADR-0093 fail-closed Credential Card non-export invariant takes precedence over all grants.
  if (FORBIDDEN_CREDENTIAL_EXPORT_ACTIONS.has(req.action)) {
    return {
      ok: false,
      errorCode: "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
      detail: `ADR-0093 forbids raw key export action ${req.action}`,
    };
  }

  // Default-deny intersection: both SELinux policy AND kotoba.grant must allow the action.
  if (!req.selinuxAllowed.has(req.action)) {
    return {
      ok: false,
      errorCode: "ERR_SELINUX_DENY",
      detail: `action ${req.action} denied by SELinux policy`,
    };
  }
  if (!req.kotobaGrantAllowed.has(req.action)) {
    return {
      ok: false,
      errorCode: "ERR_GRANT_DEFAULT_DENY",
      detail: `action ${req.action} denied by kotoba.grant default-deny intersection`,
    };
  }

  return {
    ok: true,
    errorCode: null,
    detail: `Binder parcel ${token} + SELinux ∩ kotoba.grant admitted ${req.action}`,
  };
}

// --- Family 5: APK Signing Block v2 Framing ---

export const APK_SIG_BLOCK_MAGIC = "APK Sig Block 42";
export const APK_SIG_SCHEME_V2_BLOCK_ID = 0x7109871a;

export function buildApkSigningBlockV2(
  v2SignerPayload: Uint8Array,
  overrides?: { magic?: string; endSizeDelta?: bigint },
): Uint8Array {
  const pairLen = BigInt(4 + v2SignerPayload.length);
  const pairsTotalBytes = 8 + 4 + v2SignerPayload.length;
  // size_of_block excludes the leading 8-byte size field and includes pairs + trailing 8-byte size + 16-byte magic.
  const blockSize = BigInt(pairsTotalBytes + 8 + 16);
  const totalBytes = 8 + Number(blockSize);
  const buf = new Uint8Array(totalBytes);
  const dv = new DataView(buf.buffer);

  dv.setBigUint64(0, blockSize, true);
  dv.setBigUint64(8, pairLen, true);
  dv.setUint32(16, APK_SIG_SCHEME_V2_BLOCK_ID, true);
  buf.set(v2SignerPayload, 20);

  const footerOffset = 8 + pairsTotalBytes;
  const endSize = blockSize + (overrides?.endSizeDelta ?? 0n);
  dv.setBigUint64(footerOffset, endSize, true);
  const magic = overrides?.magic ?? APK_SIG_BLOCK_MAGIC;
  buf.set(Buffer.from(magic, "ascii").subarray(0, 16), footerOffset + 8);
  return buf;
}

export function verifyApkSigningBlockV2(
  blockBytes: Uint8Array,
  expectedPayloadSha256Hex: string,
): { ok: true; blockId: number } | { ok: false; errorCode: string; detail: string } {
  if (blockBytes.length < 32) {
    return { ok: false, errorCode: "ERR_APK_SIG_BLOCK_TOO_SHORT", detail: "block < 32 bytes" };
  }
  const dv = new DataView(blockBytes.buffer, blockBytes.byteOffset, blockBytes.byteLength);
  const startSize = dv.getBigUint64(0, true);
  const endSize = dv.getBigUint64(blockBytes.length - 24, true);
  const magic = Buffer.from(blockBytes.subarray(blockBytes.length - 16)).toString("ascii");

  if (magic !== APK_SIG_BLOCK_MAGIC) {
    return {
      ok: false,
      errorCode: "ERR_APK_SIG_BLOCK_INVALID_MAGIC",
      detail: `expected ${JSON.stringify(APK_SIG_BLOCK_MAGIC)}, got ${JSON.stringify(magic)}`,
    };
  }
  if (startSize !== endSize || startSize + 8n !== BigInt(blockBytes.length)) {
    return {
      ok: false,
      errorCode: "ERR_APK_SIG_BLOCK_SIZE_MISMATCH",
      detail: `startSize=${startSize}, endSize=${endSize}, actualLen=${blockBytes.length}`,
    };
  }

  let offset = 8;
  const pairsEnd = blockBytes.length - 24;
  let foundV2Payload: Uint8Array | null = null;

  while (offset < pairsEnd) {
    if (offset + 12 > pairsEnd) {
      return {
        ok: false,
        errorCode: "ERR_APK_SIG_BLOCK_CORRUPT_PAIR",
        detail: "truncated ID-value pair header",
      };
    }
    const pairLen = Number(dv.getBigUint64(offset, true));
    offset += 8;
    if (pairLen < 4 || offset + pairLen > pairsEnd) {
      return {
        ok: false,
        errorCode: "ERR_APK_SIG_BLOCK_CORRUPT_PAIR",
        detail: `invalid pairLen=${pairLen}`,
      };
    }
    const id = dv.getUint32(offset, true);
    const val = blockBytes.subarray(offset + 4, offset + pairLen);
    if (id === APK_SIG_SCHEME_V2_BLOCK_ID) {
      foundV2Payload = val;
    }
    offset += pairLen;
  }

  if (!foundV2Payload) {
    return {
      ok: false,
      errorCode: "ERR_APK_SIG_SCHEME_V2_MISSING",
      detail: "APK Signature Scheme v2 block ID 0x7109871a not found",
    };
  }

  const actualDigest = createHash("sha256").update(foundV2Payload).digest("hex");
  if (actualDigest !== expectedPayloadSha256Hex) {
    return {
      ok: false,
      errorCode: "ERR_APK_SIG_BLOCK_DIGEST_MISMATCH",
      detail: "APK Signing Block v2 payload digest mismatch (tamper detected)",
    };
  }

  return { ok: true, blockId: APK_SIG_SCHEME_V2_BLOCK_ID };
}

// --- Family 6: DEX Header & Adler-32 Checksum ---

const ALLOWED_DEX_MAGICS = new Set<string>(["dex\n035\0", "dex\n039\0", "dex\n041\0"]);

export function computeAdler32(bytes: Uint8Array): number {
  const MOD_ADLER = 65521;
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; i++) {
    a = (a + bytes[i]) % MOD_ADLER;
    b = (b + a) % MOD_ADLER;
  }
  return ((b << 16) | a) >>> 0;
}

export function buildDexBuffer(magic: string, bodyPayload: Uint8Array = new Uint8Array(16)): Uint8Array {
  const totalSize = 112 + bodyPayload.length;
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);

  buf.set(Buffer.from(magic, "binary").subarray(0, 8), 0);
  dv.setUint32(32, totalSize, true); // file_size
  dv.setUint32(36, 0x70, true); // header_size = 112
  dv.setUint32(40, 0x12345678, true); // endian_tag
  buf.set(bodyPayload, 112);

  // SHA-1 signature over [32 .. file_size)
  const sha1 = createHash("sha1").update(buf.subarray(32)).digest();
  buf.set(sha1, 12);

  // Adler-32 checksum over [12 .. file_size)
  const checksum = computeAdler32(buf.subarray(12));
  dv.setUint32(8, checksum, true);

  return buf;
}

export function verifyDexHeader(
  dexBytes: Uint8Array,
): { ok: true; magicVersion: string; adler32: number } | { ok: false; errorCode: string; detail: string } {
  if (dexBytes.length < 112) {
    return { ok: false, errorCode: "ERR_DEX_TOO_SHORT", detail: "DEX buffer < 112-byte header" };
  }
  const magic = Buffer.from(dexBytes.subarray(0, 8)).toString("binary");
  if (!ALLOWED_DEX_MAGICS.has(magic)) {
    return {
      ok: false,
      errorCode: "ERR_DEX_INVALID_MAGIC",
      detail: `unsupported DEX magic ${JSON.stringify(magic)}`,
    };
  }
  const dv = new DataView(dexBytes.buffer, dexBytes.byteOffset, dexBytes.byteLength);
  const storedChecksum = dv.getUint32(8, true);
  const fileSize = dv.getUint32(32, true);
  const headerSize = dv.getUint32(36, true);
  const endianTag = dv.getUint32(40, true);

  if (fileSize !== dexBytes.length) {
    return {
      ok: false,
      errorCode: "ERR_DEX_FILE_SIZE_MISMATCH",
      detail: `header file_size=${fileSize} != actual ${dexBytes.length}`,
    };
  }
  if (headerSize !== 0x70) {
    return {
      ok: false,
      errorCode: "ERR_DEX_INVALID_HEADER_SIZE",
      detail: `expected header_size=0x70, got 0x${headerSize.toString(16)}`,
    };
  }
  if (endianTag !== 0x12345678) {
    return {
      ok: false,
      errorCode: "ERR_DEX_INVALID_ENDIAN_TAG",
      detail: `expected 0x12345678, got 0x${endianTag.toString(16)}`,
    };
  }
  const expectedChecksum = computeAdler32(dexBytes.subarray(12));
  if (storedChecksum !== expectedChecksum) {
    return {
      ok: false,
      errorCode: "ERR_DEX_ADLER32_MISMATCH",
      detail: `stored Adler-32 0x${storedChecksum.toString(16)} != computed 0x${expectedChecksum.toString(16)}`,
    };
  }

  return {
    ok: true,
    magicVersion: magic.slice(4, 7),
    adler32: storedChecksum,
  };
}

// --- Golden Vector Suite Runner ---

export function runGoldenDifferentialVectors(): VectorFamilyResult[] {
  const families: VectorFamilyResult[] = [];

  // 1. AVB 2.0 vbmeta
  {
    const validHeader = buildAvbVbmetaHeader({
      magic: "AVB0",
      majorVersion: 1,
      minorVersion: 4,
      authBlockSize: 512n,
      auxBlockSize: 1024n,
      algorithmType: 2,
      rollbackIndex: 42n,
      flags: 0,
      rollbackIndexLocation: 0,
    });
    const downgradeHeader = buildAvbVbmetaHeader({
      magic: "AVB0",
      majorVersion: 1,
      minorVersion: 4,
      authBlockSize: 512n,
      auxBlockSize: 1024n,
      algorithmType: 2,
      rollbackIndex: 40n,
      flags: 0,
      rollbackIndexLocation: 0,
    });
    const badMagicHeader = buildAvbVbmetaHeader({
      magic: "AVB1",
      majorVersion: 1,
      minorVersion: 4,
      authBlockSize: 512n,
      auxBlockSize: 1024n,
      algorithmType: 2,
      rollbackIndex: 42n,
      flags: 0,
      rollbackIndexLocation: 0,
    });

    const r1 = verifyAvbVbmetaHeader(validHeader, 41n);
    const r2 = verifyAvbVbmetaHeader(downgradeHeader, 41n);
    const r3 = verifyAvbVbmetaHeader(badMagicHeader, 41n);

    const cases: VectorCaseResult[] = [
      {
        caseId: "avb2.valid-monotonic-rollback",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: r1.ok ? "admit" : "refuse",
        passed: r1.ok,
        errorCode: r1.ok ? null : r1.errorCode,
        detail: r1.ok ? `AVB0 admitted at rollback_index=${r1.rollbackIndex}` : r1.detail,
      },
      {
        caseId: "avb2.anti-downgrade-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: r2.ok ? "admit" : "refuse",
        passed: !r2.ok && r2.errorCode === "ERR_AVB_ROLLBACK_DOWNGRADE",
        errorCode: r2.ok ? null : r2.errorCode,
        detail: r2.ok ? "unexpected admit" : r2.detail,
      },
      {
        caseId: "avb2.invalid-magic-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: r3.ok ? "admit" : "refuse",
        passed: !r3.ok && r3.errorCode === "ERR_AVB_INVALID_MAGIC",
        errorCode: r3.ok ? null : r3.errorCode,
        detail: r3.ok ? "unexpected admit" : r3.detail,
      },
    ];
    families.push({
      familyId: "avb2-vbmeta-rollback",
      title: "AVB 2.0 vbmeta header magic, rollback monotonicity, and anti-downgrade refusal",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  // 2. A/B boot_control
  {
    const rActive = selectActiveBootSlot([
      { slot: "_a", priority: 14, triesRemaining: 0, successfulBoot: true, verityCorrupted: false },
      { slot: "_b", priority: 15, triesRemaining: 6, successfulBoot: false, verityCorrupted: false },
    ]);
    const rFallback = selectActiveBootSlot([
      { slot: "_a", priority: 14, triesRemaining: 0, successfulBoot: true, verityCorrupted: false },
      { slot: "_b", priority: 15, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
    ]);
    const rNone = selectActiveBootSlot([
      { slot: "_a", priority: 14, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
      { slot: "_b", priority: 15, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
    ]);

    const cases: VectorCaseResult[] = [
      {
        caseId: "ab.select-highest-priority-slot",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: rActive.ok ? "admit" : "refuse",
        passed: rActive.ok && rActive.selectedSlot === "_b" && !rActive.fallbackTriggered,
        errorCode: rActive.ok ? null : rActive.errorCode,
        detail: rActive.ok ? `selected ${rActive.selectedSlot}` : rActive.detail,
      },
      {
        caseId: "ab.fallback-when-tries-exhausted",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: rFallback.ok ? "admit" : "refuse",
        passed: rFallback.ok && rFallback.selectedSlot === "_a" && rFallback.fallbackTriggered,
        errorCode: rFallback.ok ? null : rFallback.errorCode,
        detail: rFallback.ok ? `fallback to ${rFallback.selectedSlot}` : rFallback.detail,
      },
      {
        caseId: "ab.no-bootable-slot-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rNone.ok ? "admit" : "refuse",
        passed: !rNone.ok && rNone.errorCode === "ERR_NO_BOOTABLE_SLOT",
        errorCode: rNone.ok ? null : rNone.errorCode,
        detail: rNone.ok ? "unexpected admit" : rNone.detail,
      },
    ];
    families.push({
      familyId: "ab-boot-control-slot-fallback",
      title: "A/B boot_control active slot selection and fallback when tries_remaining == 0",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  // 3. Linux/GKI dual-ISA syscall W^X & capability gating
  {
    const baseCaps = new Set<string>(["mem/anon-map", "mem/protect"]);
    const rOk = evaluateGkiSyscallGate({
      isa: "x86_64",
      syscallNr: 9,
      prot: PROT_READ | PROT_WRITE,
      grantedCaps: baseCaps,
    });
    const rWxX86 = evaluateGkiSyscallGate({
      isa: "x86_64",
      syscallNr: 10,
      prot: PROT_WRITE | PROT_EXEC,
      grantedCaps: baseCaps,
    });
    const rWxArm64 = evaluateGkiSyscallGate({
      isa: "aarch64",
      syscallNr: 222,
      prot: PROT_WRITE | PROT_EXEC,
      grantedCaps: baseCaps,
    });
    const rCap = evaluateGkiSyscallGate({
      isa: "aarch64",
      syscallNr: 40,
      grantedCaps: baseCaps,
    });
    const rEnosys = evaluateGkiSyscallGate({
      isa: "x86_64",
      syscallNr: 246, // kexec_load disallowed
      grantedCaps: baseCaps,
    });

    const cases: VectorCaseResult[] = [
      {
        caseId: "gki.rw-mmap-admitted",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: rOk.ok ? "admit" : "refuse",
        passed: rOk.ok && rOk.retval === 0,
        errorCode: rOk.errorCode,
        detail: rOk.detail,
      },
      {
        caseId: "gki.x86_64-wx-eacces",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rWxX86.ok ? "admit" : "refuse",
        passed: !rWxX86.ok && rWxX86.retval === ERRNO_EACCES,
        errorCode: rWxX86.errorCode,
        detail: rWxX86.detail,
      },
      {
        caseId: "gki.aarch64-wx-eacces",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rWxArm64.ok ? "admit" : "refuse",
        passed: !rWxArm64.ok && rWxArm64.retval === ERRNO_EACCES,
        errorCode: rWxArm64.errorCode,
        detail: rWxArm64.detail,
      },
      {
        caseId: "gki.missing-cap-eperm",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rCap.ok ? "admit" : "refuse",
        passed: !rCap.ok && rCap.retval === ERRNO_EPERM,
        errorCode: rCap.errorCode,
        detail: rCap.detail,
      },
      {
        caseId: "gki.disallowed-syscall-enosys",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rEnosys.ok ? "admit" : "refuse",
        passed: !rEnosys.ok && rEnosys.retval === ERRNO_ENOSYS,
        errorCode: rEnosys.errorCode,
        detail: rEnosys.detail,
      },
    ];
    families.push({
      familyId: "gki-syscall-wx-and-cap-gate",
      title: "Linux/GKI dual-ISA syscall W^X (-EACCES) and capability gating (-EPERM / -ENOSYS)",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  // 4. Binder Parcel + SELinux -> kotoba.grant + Credential Cards
  {
    const parcel = buildBinderParcelHeader("network.awai.ICredentialCard");
    const selinuxAllowed = new Set<string>([
      "credential-card/sign-challenge",
      "service/list",
      "credential-card/export-private-key",
    ]);
    const grantAllowed = new Set<string>([
      "credential-card/sign-challenge",
      "credential-card/export-private-key",
    ]);

    const rAdmit = evaluateBinderAndGrantSecurity({
      parcelBytes: parcel,
      expectedInterfaceToken: "network.awai.ICredentialCard",
      action: "credential-card/sign-challenge",
      selinuxAllowed,
      kotobaGrantAllowed: grantAllowed,
    });
    const rDefaultDeny = evaluateBinderAndGrantSecurity({
      parcelBytes: parcel,
      expectedInterfaceToken: "network.awai.ICredentialCard",
      action: "service/list",
      selinuxAllowed,
      kotobaGrantAllowed: grantAllowed,
    });
    const rKeyExport = evaluateBinderAndGrantSecurity({
      parcelBytes: parcel,
      expectedInterfaceToken: "network.awai.ICredentialCard",
      action: "credential-card/export-private-key",
      selinuxAllowed,
      kotobaGrantAllowed: grantAllowed,
    });

    const cases: VectorCaseResult[] = [
      {
        caseId: "binder.selinux-grant-intersection-admit",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: rAdmit.ok ? "admit" : "refuse",
        passed: rAdmit.ok,
        errorCode: rAdmit.errorCode,
        detail: rAdmit.detail,
      },
      {
        caseId: "binder.grant-default-deny-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rDefaultDeny.ok ? "admit" : "refuse",
        passed: !rDefaultDeny.ok && rDefaultDeny.errorCode === "ERR_GRANT_DEFAULT_DENY",
        errorCode: rDefaultDeny.errorCode,
        detail: rDefaultDeny.detail,
      },
      {
        caseId: "binder.credential-card-key-export-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rKeyExport.ok ? "admit" : "refuse",
        passed:
          !rKeyExport.ok && rKeyExport.errorCode === "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
        errorCode: rKeyExport.errorCode,
        detail: rKeyExport.detail,
      },
    ];
    families.push({
      familyId: "binder-selinux-grant-and-credential-cards",
      title: "Binder Parcel header + SELinux->kotoba.grant default-deny & Credential Card key export refusal",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  // 5. APK Signing Block v2
  {
    const signerPayload = Buffer.from("aiueos-apk-v2-signer-certificate-and-digests", "utf8");
    const expectedSha256 = createHash("sha256").update(signerPayload).digest("hex");
    const validBlock = buildApkSigningBlockV2(signerPayload);
    const badMagicBlock = buildApkSigningBlockV2(signerPayload, { magic: "APK Sig Block 99" });
    const badSizeBlock = buildApkSigningBlockV2(signerPayload, { endSizeDelta: 8n });
    const tamperedBlock = new Uint8Array(validBlock);
    tamperedBlock[22] ^= 0xff;

    const rOk = verifyApkSigningBlockV2(validBlock, expectedSha256);
    const rBadMagic = verifyApkSigningBlockV2(badMagicBlock, expectedSha256);
    const rBadSize = verifyApkSigningBlockV2(badSizeBlock, expectedSha256);
    const rTampered = verifyApkSigningBlockV2(tamperedBlock, expectedSha256);

    const cases: VectorCaseResult[] = [
      {
        caseId: "apkv2.valid-signing-block",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: rOk.ok ? "admit" : "refuse",
        passed: rOk.ok,
        errorCode: rOk.ok ? null : rOk.errorCode,
        detail: rOk.ok ? "APK Sig Block 42 + v2 scheme 0x7109871a verified" : rOk.detail,
      },
      {
        caseId: "apkv2.invalid-magic-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rBadMagic.ok ? "admit" : "refuse",
        passed: !rBadMagic.ok && rBadMagic.errorCode === "ERR_APK_SIG_BLOCK_INVALID_MAGIC",
        errorCode: rBadMagic.ok ? null : rBadMagic.errorCode,
        detail: rBadMagic.ok ? "unexpected admit" : rBadMagic.detail,
      },
      {
        caseId: "apkv2.size-header-mismatch-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rBadSize.ok ? "admit" : "refuse",
        passed: !rBadSize.ok && rBadSize.errorCode === "ERR_APK_SIG_BLOCK_SIZE_MISMATCH",
        errorCode: rBadSize.ok ? null : rBadSize.errorCode,
        detail: rBadSize.ok ? "unexpected admit" : rBadSize.detail,
      },
      {
        caseId: "apkv2.payload-tamper-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rTampered.ok ? "admit" : "refuse",
        passed: !rTampered.ok && rTampered.errorCode === "ERR_APK_SIG_BLOCK_DIGEST_MISMATCH",
        errorCode: rTampered.ok ? null : rTampered.errorCode,
        detail: rTampered.ok ? "unexpected admit" : rTampered.detail,
      },
    ];
    families.push({
      familyId: "apk-signing-block-v2-framing",
      title: "APK Signing Block v2 ('APK Sig Block 42') framing validation and tamper refusal",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  // 6. DEX Header & Adler-32
  {
    const dex035 = buildDexBuffer("dex\n035\0", Buffer.from("aiueos-dex-035-body", "utf8"));
    const dex039 = buildDexBuffer("dex\n039\0", Buffer.from("aiueos-dex-039-body", "utf8"));
    const dex041 = buildDexBuffer("dex\n041\0", Buffer.from("aiueos-dex-041-body", "utf8"));
    const corruptMagic = buildDexBuffer("dex\n099\0", Buffer.from("aiueos-dex-099-body", "utf8"));
    const corruptAdler = new Uint8Array(dex041);
    corruptAdler[115] ^= 0x01;

    const r035 = verifyDexHeader(dex035);
    const r039 = verifyDexHeader(dex039);
    const r041 = verifyDexHeader(dex041);
    const rBadMagic = verifyDexHeader(corruptMagic);
    const rBadAdler = verifyDexHeader(corruptAdler);

    const cases: VectorCaseResult[] = [
      {
        caseId: "dex.valid-035-header-adler32",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: r035.ok ? "admit" : "refuse",
        passed: r035.ok && r035.magicVersion === "035",
        errorCode: r035.ok ? null : r035.errorCode,
        detail: r035.ok ? `dex 035 Adler-32=0x${r035.adler32.toString(16)}` : r035.detail,
      },
      {
        caseId: "dex.valid-039-header-adler32",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: r039.ok ? "admit" : "refuse",
        passed: r039.ok && r039.magicVersion === "039",
        errorCode: r039.ok ? null : r039.errorCode,
        detail: r039.ok ? `dex 039 Adler-32=0x${r039.adler32.toString(16)}` : r039.detail,
      },
      {
        caseId: "dex.valid-041-header-adler32",
        kind: "positive",
        expectedDecision: "admit",
        actualDecision: r041.ok ? "admit" : "refuse",
        passed: r041.ok && r041.magicVersion === "041",
        errorCode: r041.ok ? null : r041.errorCode,
        detail: r041.ok ? `dex 041 Adler-32=0x${r041.adler32.toString(16)}` : r041.detail,
      },
      {
        caseId: "dex.corrupt-magic-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rBadMagic.ok ? "admit" : "refuse",
        passed: !rBadMagic.ok && rBadMagic.errorCode === "ERR_DEX_INVALID_MAGIC",
        errorCode: rBadMagic.ok ? null : rBadMagic.errorCode,
        detail: rBadMagic.ok ? "unexpected admit" : rBadMagic.detail,
      },
      {
        caseId: "dex.corrupt-adler32-refusal",
        kind: "negative",
        expectedDecision: "refuse",
        actualDecision: rBadAdler.ok ? "admit" : "refuse",
        passed: !rBadAdler.ok && rBadAdler.errorCode === "ERR_DEX_ADLER32_MISMATCH",
        errorCode: rBadAdler.ok ? null : rBadAdler.errorCode,
        detail: rBadAdler.ok ? "unexpected admit" : rBadAdler.detail,
      },
    ];
    families.push({
      familyId: "dex-header-and-adler32",
      title: "DEX header (035/039/041), file_size, Adler-32 validation and corrupt magic refusal",
      passed: cases.every((c) => c.passed),
      cases,
    });
  }

  return families;
}

// ---------------------------------------------------------------------------
// Harness Orchestrator
// ---------------------------------------------------------------------------

export function runOracleHarness(
  argv: string[],
  options: RunHarnessOptions = {},
): HarnessOutput {
  const cli = parseCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  const profileCharter = validateProfileCharter(repoRoot);
  if (!profileCharter.passed) {
    throw new HarnessGuardError(
      "ERR_PROFILE_CHARTER_INVALID",
      `Invalid aosp-compat profile charter: ${profileCharter.violations.join("; ")}`,
    );
  }

  let gadOracle: GadProbeResult;
  if (cli.mode === "validate-only") {
    gadOracle = {
      hostAlias: "gad",
      hostIp: "100.82.98.110",
      vmKind: "awai-vm-android",
      probeExecuted: false,
      sshReachable: false,
      kvmReady: false,
      cuttlefishProcessesDetected: false,
      adbOnlineDeviceCount: 0,
      cuttlefishOnline: false,
      oracleStatus: "dry-run-not-probed",
      devicePassCounted: false,
      ctsScoreCounted: false,
      props: null,
      note: "validate-only dry run: zero SSH or external probes executed.",
    };
  } else if (cli.gadProbe === "skip") {
    gadOracle = {
      hostAlias: "gad",
      hostIp: "100.82.98.110",
      vmKind: "awai-vm-android",
      probeExecuted: false,
      sshReachable: false,
      kvmReady: false,
      cuttlefishProcessesDetected: false,
      adbOnlineDeviceCount: 0,
      cuttlefishOnline: false,
      oracleStatus: "skipped-unverified",
      devicePassCounted: false,
      ctsScoreCounted: false,
      props: null,
      note: "gad probe explicitly skipped via --gad-probe skip; recorded skipped-unverified per KOTOBA-296.",
    };
  } else {
    const probeFn = options.probeGadFn ?? probeLiveGadOracle;
    gadOracle = probeFn();
  }

  const families = runGoldenDifferentialVectors();
  const caseCount = families.reduce((sum, f) => sum + f.cases.length, 0);
  const passedCaseCount = families.reduce(
    (sum, f) => sum + f.cases.filter((c) => c.passed).length,
    0,
  );
  const allPassed = families.every((f) => f.passed);

  const payload: CanonicalReceiptPayload = {
    schema: "aiueos.compat-oracle-receipt.v1",
    cidType: ":cid/compat-oracle-receipt",
    epic: "KOTOBA-1045",
    tracks: ["KOTOBA-1051", "KOTOBA-1052"],
    verificationRule: "KOTOBA-296",
    mode: cli.mode,
    vmKind: cli.vmKind,
    otehonBaseline: {
      repository: "network-awai/awai-os",
      lineageosVersion: "24.0",
      androidVersion: "17",
      commit: "913c6baa",
      projectCount: 1264,
    },
    invariants: {
      otehonRuntimeFallback: false,
      linuxVmPremiseAllowed: false,
      countQemuAsCts: false,
      unverifiedEqualsUnachieved: true,
      secretsIncluded: false,
    },
    profileCharter,
    gadOracle,
    goldenVectors: {
      allPassed,
      familyCount: families.length,
      caseCount,
      passedCaseCount,
      families,
    },
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const result: HarnessOutput = {
    receiptCid: cid,
    receiptCidType: ":cid/compat-oracle-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    payload,
  };

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, `${JSON.stringify(result, null, 2)}\n`, "utf8");
  }

  return result;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const output = runOracleHarness(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    if (!output.payload.goldenVectors.allPassed) {
      process.exitCode = 1;
    }
  } catch (err) {
    if (err instanceof HarnessGuardError) {
      process.stderr.write(
        `${JSON.stringify({ ok: false, errorCode: err.code, message: err.message })}\n`,
      );
      process.exitCode = 2;
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`${JSON.stringify({ ok: false, errorCode: "ERR_UNEXPECTED", message: msg })}\n`);
      process.exitCode = 1;
    }
  }
}
