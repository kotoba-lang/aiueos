import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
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
import {
  buildCanonicalDexDifferentialCases,
  buildSyntheticApkWithSigBlockV2V3,
  evaluateAospDexArtVm,
  inspectApkZipAndSigningBlock,
  verifyApkSigningBlockV2V3Policy,
} from "./verify-zygote-art-dex-oracle.mts";

// ---------------------------------------------------------------------------
// Constants & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const CTS_VTS_ORACLE_RECEIPT_SCHEMA =
  "aiueos.7735hs-cts-vts-oracle-receipt.v1" as const;
export const CTS_VTS_ORACLE_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;

export const ALLOWED_GAD_CUTTLEFISH_SERIAL = "127.0.0.1:6520" as const;
export const EXPECTED_CUTTLEFISH_DEVICE = "vsoc_x86_64_only" as const;
export const EXPECTED_CUTTLEFISH_RELEASE = "17" as const;
export const EXPECTED_CUTTLEFISH_ABI = "x86_64" as const;
export const MIN_WEBVIEW_MAJOR_VERSION = 157 as const;
export const DEFAULT_SSH_HOST = "gad" as const;

export const REMOTE_LINKER64_PATH = "/apex/com.android.runtime/bin/linker64" as const;
export const REMOTE_BIONIC_LIBC64_PATH =
  "/apex/com.android.runtime/lib64/bionic/libc.so" as const;
export const REMOTE_LD_CONFIG_PATH = "/linkerconfig/ld.config.txt" as const;
export const REMOTE_DALVIKVM64_PATH = "/apex/com.android.art/bin/dalvikvm64" as const;
export const REMOTE_SYSTEM_APK_PATH =
  "/system/app/BookmarkProvider/BookmarkProvider.apk" as const;

export const CTS_VTS_ORACLE_SURFACE_IDS = [
  "L0.4-ram-live-initramfs-boot",
  "L4.3-green-cross-default-egress-off",
  "L5.1-binder-parcel-ipc-framing",
  "L5.2-selinux-enforcing-baseline",
  "L5.3-kotoba-grant-default-deny",
  "L6.1-apk-sig-block-v2-framing",
  "L6.2-dex-035-039-041-adler32",
  "L6.3-art-kotoba-isolation-boundary",
  "L7.1-surfaceflinger-wayland-hwc",
  "L9.4-browser-cssom-dapp-launch",
] as const;

export type CtsVtsOracleSurfaceId = (typeof CTS_VTS_ORACLE_SURFACE_IDS)[number];
export const GREEN_CROSS_SURFACE_ID = "L4.3-green-cross-default-egress-off" as const;

const REQUIRED_BINDER_SERVICES = [
  "SurfaceFlinger",
  "activity",
  "package",
  "window",
  "webviewupdate",
  "display",
  "input",
  "connectivity",
  "android.system.keystore2.IKeystoreService/default",
] as const;

const REQUIRED_LINKER_NAMESPACES = ["com_android_art", "com_android_runtime"] as const;

const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;
const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);
const PT_LOAD = 0x1;
const PT_DYNAMIC = 0x2;
const PT_TLS = 0x7;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_RELRO = 0x6474e552;
const PF_X = 0x1;
const PF_W = 0x2;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = [
  "7735hs-609d34",
  "10.10.10.99",
  "glkvm.local",
  "awai-3612-v2-transition",
];
const FORBIDDEN_PHYSICAL_ADB_TOKENS = [
  "adb-lxymqr720265220",
  "lineage_generic_x86_64",
  "model:mq",
];

export class CtsVtsOracleError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CtsVtsOracleError";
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
  cpuAbi: string;
  avbVersion: string;
}

export interface Elf64PhdrInspection {
  path: string;
  byteLength: number;
  sha256: string;
  elfClass: number;
  elfData: number;
  elfType: number;
  elfMachine: number;
  phnum: number;
  loadSegmentCount: number;
  wxLoadViolations: number;
  hasPtDynamic: boolean;
  hasPtTls: boolean;
  ptTlsMemSz: number;
  ptTlsAlign: number;
  hasPtGnuRelro: boolean;
  hasPtGnuStack: boolean;
  ptGnuStackExecutable: boolean;
}

export interface K1BinderSelinuxGrantEvidence {
  passed: true;
  serviceCount: number;
  requiredServicesPresent: Record<string, boolean>;
  selinuxEnforceMode: "Enforcing";
  shellSecurityContext: string;
  kotobaGrantParityVerified: {
    explicitGrantAdmitted: true;
    ungrantedCapabilityDenied: true;
    privilegeEscalationDenied: true;
    permissiveSelinuxDenied: true;
  };
}

export interface K2BionicLinkerPtTlsEvidence {
  passed: true;
  linker64: Elf64PhdrInspection;
  libc64: Elf64PhdrInspection;
  ldConfigPath: string;
  ldConfigByteLength: number;
  ldConfigSha256: string;
  systemSectionPresent: true;
  defaultNamespaceIsolated: true;
  defaultNamespaceVisible: boolean;
  requiredNamespacesPresent: Record<string, boolean>;
  additionalNamespaceCount: number;
}

export interface K3ZygoteArtApkEvidence {
  passed: true;
  servicemanagerPid: number;
  zygote64Pid: number;
  systemServerPid: number;
  webviewZygotePid: number;
  surfaceFlingerPid: number;
  dalvikvm64Path: string;
  dalvikvmVersionOutput: string;
  liveSystemApk: {
    apkPath: string;
    apkByteLength: number;
    apkSha256: string;
    schemeIdsHex: string[];
    hasV2Scheme: true;
    hasV3Scheme: true;
  };
  offlineDex035Parity: {
    opcodeCount: 16;
    positiveCaseCount: number;
    negativeCaseCount: number;
    allPositiveAndNegativeVerified: true;
  };
  apkPolicyRefusalsVerified: {
    v1OnlyRefused: true;
    sizeMismatchRefused: true;
    signerDowngradeRefused: true;
  };
}

export interface K4SurfaceFlingerWebViewGreenCrossEvidence {
  passed: true;
  hwcDisplayLine: string;
  displayName: string;
  displayWidth: number;
  displayHeight: number;
  densityDpi: number;
  webViewPackageName: "com.android.webview";
  webViewVersionName: string;
  webViewMajorVersion: number;
  webViewProviderValid: true;
  webViewPackageDirty: false;
  relrosFinished: number;
  greenCrossEgressOff: {
    defaultRouteAbsent: true;
    ipv4RouteCount: number;
    ipv6RouteCount: number;
    routeSummary: string[];
    // Absent in receipts sealed before KOTOBA-1045 per-network routing check.
    routeSourcesObserved?: GreenCrossRouteSource[];
    allTablesRouteCount?: number;
    perNetworkRouteCount?: number;
    allowedSinkDefaultRoutes?: string[];
  };
  adbSafetyBoundary: {
    serial: typeof ALLOWED_GAD_CUTTLEFISH_SERIAL;
    productDevice: typeof EXPECTED_CUTTLEFISH_DEVICE;
    buildRelease: typeof EXPECTED_CUTTLEFISH_RELEASE;
    cpuAbi: typeof EXPECTED_CUTTLEFISH_ABI;
    avbVersion: string;
    nonDestructiveReadOnly: true;
  };
}

export interface CtsVtsNegativeSelfCheck {
  checkId: string;
  expectedErrorCode: string;
  actualErrorCode: string;
  passed: true;
}

export interface CtsVtsOracleLiveExecution {
  executed: boolean;
  status: "dry-run-not-executed" | "live-cuttlefish-cts-vts-subset-verified";
  nonDestructiveReadOnly: true;
  targetIdentity: CuttlefishAdbTargetIdentity | null;
  k1BinderSelinuxGrant: K1BinderSelinuxGrantEvidence | null;
  k2BionicLinkerPtTls: K2BionicLinkerPtTlsEvidence | null;
  k3ZygoteArtApk: K3ZygoteArtApkEvidence | null;
  k4SurfaceFlingerWebViewGreenCross: K4SurfaceFlingerWebViewGreenCrossEvidence | null;
  verifiedSurfaceIds: string[];
}

export interface CtsVtsOraclePayload {
  schema: typeof CTS_VTS_ORACLE_RECEIPT_SCHEMA;
  cidType: typeof CTS_VTS_ORACLE_RECEIPT_CID_TYPE;
  mode: "dry-run" | "live-gad-cuttlefish";
  evidenceLevel: "cuttlefish";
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
  noMacOsGuiVerification: true;
  nonDestructiveReadOnly: true;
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
    requiredCpuAbi: typeof EXPECTED_CUTTLEFISH_ABI;
    strictRefusalOnOtherSerials: true;
  };
  offlineSubsetContractBaseline: {
    subsetDomainCount: 4;
    dexOpcodeCount: 16;
    dexPositiveCaseCount: number;
    dexNegativeCaseCount: number;
    requiredBinderServicesCount: number;
    requiredLinkerNamespacesCount: number;
  };
  liveExecution: CtsVtsOracleLiveExecution;
  negativeSelfChecks: {
    allPassed: true;
    count: number;
    checks: CtsVtsNegativeSelfCheck[];
  };
  summary: {
    gateId: "K";
    passed: true;
    subsetDomainCount: 4;
    passedDomainCount: 0 | 4;
    verifiedSurfaceIds: string[];
    binderServiceCount: number;
    selinuxEnforcing: boolean;
    bionicPtTlsVerified: boolean;
    linkerNamespaceIsolated: boolean;
    dalvikvmArtVerified: boolean;
    liveApkV2V3Verified: boolean;
    webView157Healthy: boolean;
    greenCrossDefaultRouteAbsent: boolean;
    negativeSelfCheckCount: number;
    nonDestructiveReadOnly: true;
    zeroPrivateKeyMaterialConfirmed: true;
    forbiddenTokensAbsent: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface CtsVtsOracleReceiptOutput extends CtsVtsOraclePayload {
  receiptCid: string;
  receiptCidType: typeof CTS_VTS_ORACLE_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export interface LiveCtsVtsSnapshot {
  sshHost: string;
  serial: string;
  productDevice: string;
  buildRelease: string;
  buildFingerprint: string;
  cpuAbi: string;
  avbVersion: string;
  serviceListRaw: string;
  selinuxEnforceRaw: string;
  shellIdZRaw: string;
  linker64Bytes: Uint8Array;
  libc64Bytes: Uint8Array;
  ldConfigRaw: string;
  psRaw: string;
  dalvikvmVersionOutput: string;
  systemApkBytes: Uint8Array;
  systemApkPath: string;
  sfDisplayIdRaw: string;
  wmSizeRaw: string;
  wmDensityRaw: string;
  dumpsysWebViewUpdateRaw: string;
  ipRouteRaw: string;
  ip6RouteRaw: string;
  ipRouteAllTablesRaw: string;
  ip6RouteAllTablesRaw: string;
  connectivityDumpRaw: string;
}

export type LiveCtsVtsCollectorFn = (input: {
  sshHost: string;
  serial: string;
}) => LiveCtsVtsSnapshot;

export interface RunCtsVtsOracleOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  liveCollectorOverride?: LiveCtsVtsCollectorFn;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedCtsVtsOracleCliArgs {
  mode: "dry-run" | "live-gad-cuttlefish";
  sshHost: string;
  serial: string;
  outPath: string | null;
  verifyPath: string | null;
}

// ---------------------------------------------------------------------------
// Fail-Closed Guards (Target Lock, KOTOBA-296, ADR-0011, ADR-0093)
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

export function assertForbiddenTokensAbsentFromCtsVtsReceipt(receipt: unknown): void {
  const serialized = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  const lower = serialized.toLowerCase();
  for (const tok of FORBIDDEN_PHYSICAL_HOST_TOKENS) {
    if (lower.includes(tok)) {
      throw new CtsVtsOracleError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden protected physical host token (${tok}).`,
      );
    }
  }
  for (const tok of RETIRED_LINUX_VM_TOKENS) {
    if (lower.includes(tok)) {
      throw new CtsVtsOracleError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden retired Linux VM token (${tok}).`,
      );
    }
  }
  for (const tok of FORBIDDEN_PHYSICAL_ADB_TOKENS) {
    if (lower.includes(tok)) {
      throw new CtsVtsOracleError(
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
    throw new CtsVtsOracleError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: Gate K CTS/VTS oracle receipt must carry evidenceLevel='cuttlefish'; got '${String(gate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new CtsVtsOracleError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalScorePct must remain strictly 0 (KOTOBA-296); got ${String(gate.physicalScorePct)}.`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new CtsVtsOracleError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: strictHardwareVerified must remain strictly false (KOTOBA-296); got ${String(gate.strictHardwareVerified)}.`,
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new CtsVtsOracleError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalAcceptanceClaimed must remain strictly false (KOTOBA-296); got ${String(gate.physicalAcceptanceClaimed)}.`,
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new CtsVtsOracleError(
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
    throw new CtsVtsOracleError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      `Fail-closed ADB guard: only '${ALLOWED_GAD_CUTTLEFISH_SERIAL}' on gad is permitted; strictly refused serial '${trimmed}'.`,
    );
  }
}

export function assertAllowedCuttlefishAdbTarget(identity: {
  serial: string;
  productDevice: string;
  buildRelease: string;
  cpuAbi?: string;
}): void {
  assertAllowedCuttlefishSerial(identity.serial);

  const device = identity.productDevice.trim();
  if (device !== EXPECTED_CUTTLEFISH_DEVICE) {
    throw new CtsVtsOracleError(
      "ERR_CUTTLEFISH_DEVICE_MISMATCH",
      `Fail-closed Cuttlefish guard: ro.product.device must be '${EXPECTED_CUTTLEFISH_DEVICE}'; got '${device}'.`,
    );
  }

  const release = identity.buildRelease.trim();
  if (release !== EXPECTED_CUTTLEFISH_RELEASE) {
    throw new CtsVtsOracleError(
      "ERR_CUTTLEFISH_RELEASE_MISMATCH",
      `Fail-closed Cuttlefish guard: ro.build.version.release must be '${EXPECTED_CUTTLEFISH_RELEASE}'; got '${release}'.`,
    );
  }

  if (identity.cpuAbi !== undefined && identity.cpuAbi.trim() !== EXPECTED_CUTTLEFISH_ABI) {
    throw new CtsVtsOracleError(
      "ERR_CUTTLEFISH_ABI_MISMATCH",
      `Fail-closed Cuttlefish guard: ro.product.cpu.abi must be '${EXPECTED_CUTTLEFISH_ABI}'; got '${identity.cpuAbi.trim()}'.`,
    );
  }
}

function assertAllowedHostAndSerial(sshHost: string, serial: string): void {
  assertAllowedCuttlefishSerial(serial);
  if (isForbiddenPhysicalHost(sshHost)) {
    throw new CtsVtsOracleError(
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      `Refused protected physical host '${sshHost}'.`,
    );
  }
}

// ---------------------------------------------------------------------------
// Domain K1: Binder Service Registry + SELinux / kotoba.grant Default-Deny
// ---------------------------------------------------------------------------

export function evaluateBinderSelinuxGrantDecision(req: {
  selinuxMode: string;
  service: string;
  capability: string;
  grantedCapabilities: readonly string[];
  callerUid: number;
}): { admitted: true; service: string; capability: string } {
  if (req.selinuxMode.trim() !== "Enforcing") {
    throw new CtsVtsOracleError(
      "ERR_SELINUX_NOT_ENFORCING",
      `SELinux must be Enforcing; got '${req.selinuxMode.trim()}'.`,
    );
  }
  const grantSet = new Set(req.grantedCapabilities);
  if (!grantSet.has(req.capability)) {
    throw new CtsVtsOracleError(
      "ERR_KOTOBA_GRANT_DEFAULT_DENY",
      `kotoba.grant default-deny: caller uid=${req.callerUid} lacks grant '${req.capability}' for Binder service '${req.service}'.`,
    );
  }
  if (req.callerUid < 10000 && req.capability.startsWith("kotoba.privilege.")) {
    throw new CtsVtsOracleError(
      "ERR_KOTOBA_GRANT_DEFAULT_DENY",
      `kotoba.grant refused privilege escalation capability '${req.capability}' for uid=${req.callerUid}.`,
    );
  }
  return { admitted: true, service: req.service, capability: req.capability };
}

export function parseK1BinderSelinuxGrantEvidence(input: {
  serviceListRaw: string;
  selinuxEnforceRaw: string;
  shellIdZRaw: string;
}): K1BinderSelinuxGrantEvidence {
  const services = new Set<string>();
  for (const line of input.serviceListRaw.split(/\r?\n/)) {
    const m = line.trim().match(/^\d+\s+([^\s:]+):/);
    if (m) services.add(m[1]);
  }

  if (services.size < 100) {
    throw new CtsVtsOracleError(
      "ERR_BINDER_REGISTRY_INCOMPLETE",
      `Expected >= 100 registered Binder services on Cuttlefish; got ${services.size}.`,
    );
  }

  const requiredServicesPresent: Record<string, boolean> = {};
  for (const svc of REQUIRED_BINDER_SERVICES) {
    const present = services.has(svc);
    requiredServicesPresent[svc] = present;
    if (!present) {
      throw new CtsVtsOracleError(
        "ERR_BINDER_REQUIRED_SERVICE_MISSING",
        `Required Binder service '${svc}' is missing from service list.`,
      );
    }
  }

  const enforceMode = input.selinuxEnforceRaw.trim();
  if (enforceMode !== "Enforcing") {
    throw new CtsVtsOracleError(
      "ERR_SELINUX_NOT_ENFORCING",
      `Cuttlefish SELinux mode must be 'Enforcing'; got '${enforceMode}'.`,
    );
  }

  const contextStr = input.shellIdZRaw.trim();
  if (!/^u:r:shell:s0\b/.test(contextStr)) {
    throw new CtsVtsOracleError(
      "ERR_SELINUX_CONTEXT_INVALID",
      `Expected shell SELinux context 'u:r:shell:s0', got '${contextStr}'.`,
    );
  }

  evaluateBinderSelinuxGrantDecision({
    selinuxMode: enforceMode,
    service: "SurfaceFlinger",
    capability: "kotoba.display.compose",
    grantedCapabilities: ["kotoba.display.compose"],
    callerUid: 10124,
  });

  expectOracleError("k1-ungranted-deny", "ERR_KOTOBA_GRANT_DEFAULT_DENY", () =>
    evaluateBinderSelinuxGrantDecision({
      selinuxMode: enforceMode,
      service: "android.system.keystore2.IKeystoreService/default",
      capability: "kotoba.keystore.export-raw",
      grantedCapabilities: ["kotoba.display.compose"],
      callerUid: 10124,
    }),
  );

  expectOracleError("k1-escalation-deny", "ERR_KOTOBA_GRANT_DEFAULT_DENY", () =>
    evaluateBinderSelinuxGrantDecision({
      selinuxMode: enforceMode,
      service: "package",
      capability: "kotoba.privilege.root-install",
      grantedCapabilities: ["kotoba.privilege.root-install"],
      callerUid: 2000,
    }),
  );

  expectOracleError("k1-permissive-deny", "ERR_SELINUX_NOT_ENFORCING", () =>
    evaluateBinderSelinuxGrantDecision({
      selinuxMode: "Permissive",
      service: "SurfaceFlinger",
      capability: "kotoba.display.compose",
      grantedCapabilities: ["kotoba.display.compose"],
      callerUid: 10124,
    }),
  );

  return {
    passed: true,
    serviceCount: services.size,
    requiredServicesPresent,
    selinuxEnforceMode: "Enforcing",
    shellSecurityContext: contextStr,
    kotobaGrantParityVerified: {
      explicitGrantAdmitted: true,
      ungrantedCapabilityDenied: true,
      privilegeEscalationDenied: true,
      permissiveSelinuxDenied: true,
    },
  };
}

// ---------------------------------------------------------------------------
// Domain K2: Bionic linker64 / libc.so ELF64 / PT_TLS / Linker Namespace
// ---------------------------------------------------------------------------

export function inspectElf64Binary(
  bytes: Uint8Array,
  path: string,
  options: { requirePtTls?: boolean; requireGnuRelro?: boolean; requireNonExecStack?: boolean } = {},
): Elf64PhdrInspection {
  const buf = Buffer.from(bytes);
  if (buf.length < 64 || !buf.subarray(0, 4).equals(ELF_MAGIC)) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_INVALID",
      `${path}: missing 4-byte ELF magic (7f 45 4c 46).`,
    );
  }
  const elfClass = buf[4];
  const elfData = buf[5];
  const elfType = buf.readUInt16LE(16);
  const elfMachine = buf.readUInt16LE(18);
  if (elfClass !== 2 || elfData !== 1 || (elfType !== 2 && elfType !== 3) || elfMachine !== 62) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_INVALID",
      `${path}: expected ELF64 LSB x86_64 ET_EXEC/ET_DYN; got class=${elfClass}, data=${elfData}, type=${elfType}, machine=${elfMachine}.`,
    );
  }

  const phoff = Number(buf.readBigUInt64LE(32));
  const phentsize = buf.readUInt16LE(54);
  const phnum = buf.readUInt16LE(56);
  if (phentsize < 56 || phnum < 1 || phoff + phentsize * phnum > buf.length) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_INVALID",
      `${path}: invalid ELF64 program header table (phoff=${phoff}, phentsize=${phentsize}, phnum=${phnum}, len=${buf.length}).`,
    );
  }

  let loadSegmentCount = 0;
  let wxLoadViolations = 0;
  let hasPtDynamic = false;
  let hasPtTls = false;
  let ptTlsMemSz = 0;
  let ptTlsAlign = 0;
  let hasPtGnuRelro = false;
  let hasPtGnuStack = false;
  let ptGnuStackExecutable = false;

  for (let i = 0; i < phnum; i++) {
    const off = phoff + i * phentsize;
    const pType = buf.readUInt32LE(off);
    const pFlags = buf.readUInt32LE(off + 4);
    const pMemSz = Number(buf.readBigUInt64LE(off + 40));
    const pAlign = Number(buf.readBigUInt64LE(off + 48));

    if (pType === PT_LOAD) {
      loadSegmentCount++;
      if ((pFlags & (PF_W | PF_X)) === (PF_W | PF_X)) {
        wxLoadViolations++;
      }
    } else if (pType === PT_DYNAMIC) {
      hasPtDynamic = true;
    } else if (pType === PT_TLS) {
      hasPtTls = true;
      ptTlsMemSz = pMemSz;
      ptTlsAlign = pAlign;
    } else if (pType === PT_GNU_RELRO) {
      hasPtGnuRelro = true;
    } else if (pType === PT_GNU_STACK) {
      hasPtGnuStack = true;
      if ((pFlags & PF_X) !== 0) {
        ptGnuStackExecutable = true;
      }
    }
  }

  if (loadSegmentCount === 0 || wxLoadViolations > 0) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_WX_VIOLATION",
      `${path}: ELF64 W^X violation (loadSegmentCount=${loadSegmentCount}, wxLoadViolations=${wxLoadViolations}).`,
    );
  }
  if (options.requireNonExecStack && ptGnuStackExecutable) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_EXEC_STACK_FORBIDDEN",
      `${path}: PT_GNU_STACK has executable PF_X flag.`,
    );
  }
  if (options.requireGnuRelro && !hasPtGnuRelro) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_MISSING_RELRO",
      `${path}: missing PT_GNU_RELRO segment.`,
    );
  }
  if (options.requirePtTls && (!hasPtTls || ptTlsMemSz <= 0 || ptTlsAlign < 8)) {
    throw new CtsVtsOracleError(
      "ERR_BIONIC_PT_TLS_MISSING",
      `${path}: missing valid PT_TLS segment (hasPtTls=${hasPtTls}, memsz=${ptTlsMemSz}, align=${ptTlsAlign}).`,
    );
  }

  return {
    path,
    byteLength: buf.length,
    sha256: createHash("sha256").update(buf).digest("hex"),
    elfClass,
    elfData,
    elfType,
    elfMachine,
    phnum,
    loadSegmentCount,
    wxLoadViolations,
    hasPtDynamic,
    hasPtTls,
    ptTlsMemSz,
    ptTlsAlign,
    hasPtGnuRelro,
    hasPtGnuStack,
    ptGnuStackExecutable,
  };
}

export function parseLinkerNamespaceConfig(ldConfigRaw: string): {
  systemSectionPresent: true;
  defaultNamespaceIsolated: true;
  defaultNamespaceVisible: boolean;
  requiredNamespacesPresent: Record<string, boolean>;
  additionalNamespaceCount: number;
} {
  const lines = ldConfigRaw.split(/\r?\n/).map((l) => l.trim());
  const systemIdx = lines.findIndex((l) => l === "[system]");
  if (systemIdx < 0) {
    throw new CtsVtsOracleError(
      "ERR_LINKER_NAMESPACE_NOT_ISOLATED",
      "Linker config /linkerconfig/ld.config.txt is missing [system] section.",
    );
  }
  const nextSectionIdx = lines.findIndex((l, idx) => idx > systemIdx && /^\[.+\]$/.test(l));
  const sysLines = lines.slice(systemIdx + 1, nextSectionIdx > 0 ? nextSectionIdx : lines.length);

  const isolated = sysLines.some((l) => /^namespace\.default\.isolated\s*=\s*true$/i.test(l));
  if (!isolated) {
    throw new CtsVtsOracleError(
      "ERR_LINKER_NAMESPACE_NOT_ISOLATED",
      "[system] namespace.default.isolated = true is not enforced.",
    );
  }
  const visible = sysLines.some((l) => /^namespace\.default\.visible\s*=\s*true$/i.test(l));

  const additionalLine = sysLines.find((l) => /^additional\.namespaces\s*=/.test(l)) ?? "";
  const nsTokens = additionalLine
    .replace(/^additional\.namespaces\s*=\s*/, "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const nsSet = new Set(nsTokens);

  const requiredNamespacesPresent: Record<string, boolean> = {};
  for (const ns of REQUIRED_LINKER_NAMESPACES) {
    const present = nsSet.has(ns);
    requiredNamespacesPresent[ns] = present;
    if (!present) {
      throw new CtsVtsOracleError(
        "ERR_LINKER_REQUIRED_NAMESPACE_MISSING",
        `[system] additional.namespaces missing required namespace '${ns}'.`,
      );
    }
  }

  return {
    systemSectionPresent: true,
    defaultNamespaceIsolated: true,
    defaultNamespaceVisible: visible,
    requiredNamespacesPresent,
    additionalNamespaceCount: nsSet.size,
  };
}

export function parseK2BionicLinkerPtTlsEvidence(input: {
  linker64Bytes: Uint8Array;
  libc64Bytes: Uint8Array;
  ldConfigRaw: string;
}): K2BionicLinkerPtTlsEvidence {
  const linker64 = inspectElf64Binary(input.linker64Bytes, REMOTE_LINKER64_PATH, {
    requireGnuRelro: true,
    requireNonExecStack: true,
  });
  if (!linker64.hasPtDynamic) {
    throw new CtsVtsOracleError(
      "ERR_ELF64_INVALID",
      `${REMOTE_LINKER64_PATH}: missing PT_DYNAMIC segment.`,
    );
  }

  const libc64 = inspectElf64Binary(input.libc64Bytes, REMOTE_BIONIC_LIBC64_PATH, {
    requirePtTls: true,
    requireGnuRelro: true,
    requireNonExecStack: true,
  });

  const ns = parseLinkerNamespaceConfig(input.ldConfigRaw);
  const ldConfigBuf = Buffer.from(input.ldConfigRaw, "utf8");

  return {
    passed: true,
    linker64,
    libc64,
    ldConfigPath: REMOTE_LD_CONFIG_PATH,
    ldConfigByteLength: ldConfigBuf.length,
    ldConfigSha256: createHash("sha256").update(ldConfigBuf).digest("hex"),
    ...ns,
  };
}

// ---------------------------------------------------------------------------
// Domain K3: Zygote64 / ART dalvikvm64 + APK v2/v3 + DEX 035 Parity
// ---------------------------------------------------------------------------

export function parseK3ZygoteArtApkEvidence(input: {
  psRaw: string;
  dalvikvmVersionOutput: string;
  systemApkBytes: Uint8Array;
  systemApkPath: string;
}): K3ZygoteArtApkEvidence {
  const procs: Array<{ pid: number; ppid: number; user: string; name: string }> = [];
  for (const line of input.psRaw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^PID\b/i.test(trimmed)) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 4) continue;
    const pid = Number(cols[0]);
    const ppid = Number(cols[1]);
    const user = cols[2];
    const name = cols[cols.length - 1];
    if (Number.isInteger(pid) && Number.isInteger(ppid)) {
      procs.push({ pid, ppid, user, name });
    }
  }

  const servicemanager = procs.find((p) => p.name === "servicemanager" && p.ppid === 1);
  const zygote64 = procs.find((p) => p.name === "zygote64" && p.ppid === 1 && p.user === "root");
  const systemServer = zygote64
    ? procs.find((p) => p.name === "system_server" && p.ppid === zygote64.pid && p.user === "system")
    : undefined;
  const webviewZygote = zygote64
    ? procs.find((p) => p.name === "webview_zygote" && p.ppid === zygote64.pid)
    : undefined;
  const surfaceFlinger = procs.find((p) => p.name === "surfaceflinger" && p.ppid === 1);

  if (!servicemanager || !zygote64 || !systemServer || !webviewZygote || !surfaceFlinger) {
    throw new CtsVtsOracleError(
      "ERR_ZYGOTE_PROCESS_TREE_INVALID",
      `Incomplete Cuttlefish core process tree (servicemanager=${Boolean(servicemanager)}, zygote64=${Boolean(zygote64)}, systemServer=${Boolean(systemServer)}, webviewZygote=${Boolean(webviewZygote)}, surfaceflinger=${Boolean(surfaceFlinger)}).`,
    );
  }

  const dalvikVer = input.dalvikvmVersionOutput.trim();
  if (!/ART version\s+\d+\.\d+.*x86_64/i.test(dalvikVer)) {
    throw new CtsVtsOracleError(
      "ERR_DALVIKVM_VERSION_INVALID",
      `Expected x86_64 ART dalvikvm64 version string; got '${dalvikVer}'.`,
    );
  }

  const liveApk = inspectApkZipAndSigningBlock(input.systemApkBytes, input.systemApkPath);
  if (!liveApk.hasV2Scheme || !liveApk.hasV3Scheme) {
    throw new CtsVtsOracleError(
      "ERR_APK_V2_OR_V3_MISSING",
      `${input.systemApkPath}: expected both APK Signing Block v2 and v3; got [${liveApk.schemeIdsHex.join(", ")}].`,
    );
  }

  // Deterministic offline DEX 035 parity baseline (5/5 positive, 4/4 negative)
  const { positiveCases, negativeCases } = buildCanonicalDexDifferentialCases();
  for (const pos of positiveCases) {
    const res = evaluateAospDexArtVm(pos.dexBytes);
    if (res.stdout.trim() !== pos.expectedStdout || res.resultValue !== pos.expectedResult) {
      throw new CtsVtsOracleError(
        "ERR_DEX_VM_PARITY_MISMATCH",
        `DEX 035 reference parity mismatch on ${pos.caseId}.`,
      );
    }
  }
  for (const neg of negativeCases) {
    let threwExpected = false;
    try {
      evaluateAospDexArtVm(neg.dexBytes);
    } catch (err) {
      if ((err as { code?: string })?.code === neg.expectedErrorCode) {
        threwExpected = true;
      }
    }
    if (!threwExpected) {
      throw new CtsVtsOracleError(
        "ERR_DEX_VM_PARITY_MISMATCH",
        `Negative DEX 035 case ${neg.caseId} did not fail with ${neg.expectedErrorCode}.`,
      );
    }
  }

  // APK policy refusal controls via Gate J verified primitives
  const v1Only = buildSyntheticApkWithSigBlockV2V3({ includeV2: false, includeV3: false });
  expectApkGateError("k3-v1-only", "ERR_APK_V1_ONLY_REFUSED", () =>
    inspectApkZipAndSigningBlock(v1Only, "synthetic-v1-only.apk"),
  );
  const badSize = buildSyntheticApkWithSigBlockV2V3({ endSizeDelta: 8n });
  expectApkGateError("k3-size-mismatch", "ERR_APK_SIG_BLOCK_SIZE_MISMATCH", () =>
    inspectApkZipAndSigningBlock(badSize, "synthetic-bad-size.apk"),
  );
  const validSynthetic = buildSyntheticApkWithSigBlockV2V3({ includeV2: true, includeV3: true });
  expectApkGateError("k3-signer-downgrade", "ERR_APK_SIGNER_DOWNGRADE_REFUSED", () =>
    verifyApkSigningBlockV2V3Policy({
      apkBytes: validSynthetic,
      apkPath: "synthetic-downgrade.apk",
      signerGeneration: 1,
      minAcceptedSignerGeneration: 2,
    }),
  );

  return {
    passed: true,
    servicemanagerPid: servicemanager.pid,
    zygote64Pid: zygote64.pid,
    systemServerPid: systemServer.pid,
    webviewZygotePid: webviewZygote.pid,
    surfaceFlingerPid: surfaceFlinger.pid,
    dalvikvm64Path: REMOTE_DALVIKVM64_PATH,
    dalvikvmVersionOutput: dalvikVer,
    liveSystemApk: {
      apkPath: liveApk.apkPath,
      apkByteLength: liveApk.apkByteLength,
      apkSha256: liveApk.apkSha256,
      schemeIdsHex: liveApk.schemeIdsHex,
      hasV2Scheme: true,
      hasV3Scheme: true,
    },
    offlineDex035Parity: {
      opcodeCount: 16,
      positiveCaseCount: positiveCases.length,
      negativeCaseCount: negativeCases.length,
      allPositiveAndNegativeVerified: true,
    },
    apkPolicyRefusalsVerified: {
      v1OnlyRefused: true,
      sizeMismatchRefused: true,
      signerDowngradeRefused: true,
    },
  };
}

// ---------------------------------------------------------------------------
// Domain K4: SurfaceFlinger + WebView 157 + Green-Cross Egress-Off / ADB Guard
// ---------------------------------------------------------------------------

// Green-Cross allows no default route in any table. Android keeps a default
// route on dummy0 (a discard-only sink) in its own table, and kernel route
// types unreachable/blackhole/prohibit/throw never forward. Those are the only
// default-shaped routes allowed. Split defaults (0.0.0.0/1 + 128.0.0.0/1, ::/1
// + 8000::/1) count as default routes.
export const GREEN_CROSS_ROUTE_SOURCES = [
  "main-table",
  "all-tables",
  "connectivity-per-network",
] as const;
export type GreenCrossRouteSource = (typeof GREEN_CROSS_ROUTE_SOURCES)[number];
export const GREEN_CROSS_SINK_INTERFACES = ["dummy0", "lo"] as const;
const GREEN_CROSS_NON_FORWARDING_ROUTE_TYPES = ["unreachable", "blackhole", "prohibit", "throw"];
const GREEN_CROSS_DEFAULT_DESTINATIONS = new Set([
  "default",
  "0.0.0.0/0",
  "::/0",
  "0.0.0.0/1",
  "128.0.0.0/1",
  "::/1",
  "8000::/1",
]);

export interface GreenCrossPerNetworkSources {
  ipRouteAllTablesRaw: string;
  ip6RouteAllTablesRaw: string;
  connectivityDumpRaw: string;
}

export interface GreenCrossSourceFinding {
  source: GreenCrossRouteSource;
  observedRouteCount: number;
  violations: string[];
  allowedSinkDefaultRoutes: string[];
}

function routeLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

function isSinkOrNonForwardingDefault(line: string): boolean {
  const tokens = line.split(/\s+/);
  if (GREEN_CROSS_NON_FORWARDING_ROUTE_TYPES.includes(tokens[0].toLowerCase())) return true;
  const devIdx = tokens.indexOf("dev");
  const dev = devIdx >= 0 ? tokens[devIdx + 1] : "";
  return (
    !tokens.includes("via") &&
    (GREEN_CROSS_SINK_INTERFACES as readonly string[]).includes(dev)
  );
}

// One `ip route` line: a default-shaped destination must be a sink or a
// non-forwarding type; any gateway must sit on the Cuttlefish host link.
function classifyIpRouteLine(line: string): "ok" | "sink" | "violation" {
  const tokens = line.split(/\s+/);
  const typed = GREEN_CROSS_NON_FORWARDING_ROUTE_TYPES.includes(tokens[0].toLowerCase()) ||
    ["local", "broadcast", "multicast", "anycast", "unicast"].includes(tokens[0].toLowerCase());
  const dest = (typed ? tokens[1] : tokens[0]) ?? "";
  if (GREEN_CROSS_DEFAULT_DESTINATIONS.has(dest.toLowerCase())) {
    return isSinkOrNonForwardingDefault(line) ? "sink" : "violation";
  }
  if (/\bvia\s+(?!192\.168\.97\.)/i.test(line)) return "violation";
  return "ok";
}

function evaluateIpRouteSource(source: GreenCrossRouteSource, lines: string[]): GreenCrossSourceFinding {
  const violations: string[] = [];
  const allowedSinkDefaultRoutes: string[] = [];
  for (const line of lines) {
    const c = classifyIpRouteLine(line);
    if (c === "violation") violations.push(line);
    if (c === "sink") allowedSinkDefaultRoutes.push(line);
  }
  return { source, observedRouteCount: lines.length, violations, allowedSinkDefaultRoutes };
}

// ConnectivityService keeps each network's routes in its own policy table;
// `dumpsys connectivity` prints them as LinkProperties `Routes: [ a, b ]`
// with entries `DEST -> GATEWAY IFACE ...`.
export function parseConnectivityLinkPropertiesRoutes(raw: string): string[] {
  const entries: string[] = [];
  for (const m of raw.matchAll(/Routes:\s*\[([^\]]*)\]/g)) {
    for (const e of m[1].split(",")) {
      const t = e.trim();
      if (t.length > 0) entries.push(t);
    }
  }
  return entries;
}

function evaluateConnectivitySource(raw: string): GreenCrossSourceFinding {
  const routes = parseConnectivityLinkPropertiesRoutes(raw);
  const violations: string[] = [];
  const allowedSinkDefaultRoutes: string[] = [];
  for (const r of routes) {
    const [dest, , gateway, iface] = r.split(/\s+/);
    const unreachable = /\bunreachable\b|\bthrow\b/i.test(r);
    if (GREEN_CROSS_DEFAULT_DESTINATIONS.has((dest ?? "").toLowerCase())) {
      const sink =
        unreachable ||
        ((GREEN_CROSS_SINK_INTERFACES as readonly string[]).includes(iface ?? "") &&
          (gateway === "0.0.0.0" || gateway === "::"));
      (sink ? allowedSinkDefaultRoutes : violations).push(r);
    }
  }
  const active = raw.match(/Active default network:\s*(\S+)/);
  if (active && active[1].toLowerCase() !== "none") {
    violations.push(`Active default network: ${active[1]}`);
  }
  return {
    source: "connectivity-per-network",
    observedRouteCount: routes.length,
    violations,
    allowedSinkDefaultRoutes,
  };
}

// Per-source findings, never throwing: used for per-check pass/fail counts.
export function evaluateGreenCrossRouteSources(
  ipRouteRaw: string,
  ip6RouteRaw: string,
  perNetwork: GreenCrossPerNetworkSources,
): GreenCrossSourceFinding[] {
  return [
    evaluateIpRouteSource("main-table", [...routeLines(ipRouteRaw), ...routeLines(ip6RouteRaw)]),
    evaluateIpRouteSource("all-tables", [
      ...routeLines(perNetwork.ipRouteAllTablesRaw),
      ...routeLines(perNetwork.ip6RouteAllTablesRaw),
    ]),
    evaluateConnectivitySource(perNetwork.connectivityDumpRaw),
  ];
}

export function verifyGreenCrossRoutesEgressOff(
  ipRouteRaw: string,
  ip6RouteRaw: string,
  perNetwork?: GreenCrossPerNetworkSources,
): {
  defaultRouteAbsent: true;
  ipv4RouteCount: number;
  ipv6RouteCount: number;
  routeSummary: string[];
  routeSourcesObserved: GreenCrossRouteSource[];
  allTablesRouteCount: number;
  perNetworkRouteCount: number;
  allowedSinkDefaultRoutes: string[];
} {
  const v4Lines = routeLines(ipRouteRaw);
  const v6Lines = routeLines(ip6RouteRaw);
  const main = evaluateIpRouteSource("main-table", [...v4Lines, ...v6Lines]);
  if (main.violations.length > 0) {
    throw new CtsVtsOracleError(
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      `Green-Cross ADR-2608130100 violation: external egress route detected in main table ('${main.violations[0]}').`,
    );
  }
  // The main table alone hides per-network default routes, so a verdict
  // without the per-network sources is refused rather than passed.
  if (
    !perNetwork ||
    !perNetwork.ipRouteAllTablesRaw.trim() ||
    !perNetwork.connectivityDumpRaw.trim()
  ) {
    throw new CtsVtsOracleError(
      "ERR_GREEN_CROSS_ROUTE_SOURCE_UNOBSERVED",
      "Green-Cross egress-off needs `ip route show table all`, `ip -6 route show table all` and `dumpsys connectivity`; the main table alone hides per-network default routes.",
    );
  }
  const findings = evaluateGreenCrossRouteSources(ipRouteRaw, ip6RouteRaw, perNetwork);
  for (const f of findings) {
    if (f.violations.length > 0) {
      throw new CtsVtsOracleError(
        "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
        `Green-Cross ADR-2608130100 violation: external egress route detected in ${f.source} ('${f.violations[0]}').`,
      );
    }
  }

  return {
    defaultRouteAbsent: true,
    ipv4RouteCount: v4Lines.length,
    ipv6RouteCount: v6Lines.length,
    routeSummary: [...v4Lines, ...v6Lines],
    routeSourcesObserved: [...GREEN_CROSS_ROUTE_SOURCES],
    allTablesRouteCount: findings[1].observedRouteCount,
    perNetworkRouteCount: findings[2].observedRouteCount,
    allowedSinkDefaultRoutes: [...findings[1].allowedSinkDefaultRoutes, ...findings[2].allowedSinkDefaultRoutes],
  };
}

// Recorded on 2026-12-17 from the shared gad instance 127.0.0.1:6520 (the one
// the 2026-12-16 K1-K4 receipt measured) during an earlier read-only probe; it
// is replayed here and never re-read from 6520. Its main table had no default
// route, so the old main-table-only check passed, while ConnectivityService
// held a validated cellular network with 0.0.0.0/0 -> 192.168.97.1.
export const RECORDED_6520_GREEN_CROSS_SHAPE = {
  recordedAt: "2026-12-17",
  serial: "127.0.0.1:6520",
  ipRouteRaw: "192.168.97.0/30 dev buried_eth0 proto kernel scope link src 192.168.97.2\n",
  ip6RouteRaw: "",
  connectivityDumpRaw:
    "Active default network: 100\n" +
    "  NetworkAgentInfo{network{100}  handle{432902426637}  ni{MOBILE[LTE] CONNECTED extra: akcell.mobi} " +
    "lp{{InterfaceName: buried_eth0 LinkAddresses: [ 192.168.97.2/30 ] DnsAddresses: [ /8.8.8.8 ] " +
    "Routes: [ 0.0.0.0/0 -> 192.168.97.1 buried_eth0 mtu 1500,192.168.97.0/30 -> 0.0.0.0 buried_eth0 mtu 0 ]}}  " +
    "nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&VALIDATED ]}\n",
} as const;

// A K4 receipt sealed before the per-network sources were read only proves the
// main table. Its Green-Cross claim does not count.
export function greenCrossEvidenceCoversAllRouteSources(
  evidence: { routeSourcesObserved?: readonly string[] } | null | undefined,
): boolean {
  const seen = new Set(evidence?.routeSourcesObserved ?? []);
  return GREEN_CROSS_ROUTE_SOURCES.every((src) => seen.has(src));
}

export function parseK4SurfaceFlingerWebViewGreenCrossEvidence(input: {
  serial: string;
  productDevice: string;
  buildRelease: string;
  cpuAbi: string;
  avbVersion: string;
  sfDisplayIdRaw: string;
  wmSizeRaw: string;
  wmDensityRaw: string;
  dumpsysWebViewUpdateRaw: string;
  ipRouteRaw: string;
  ip6RouteRaw: string;
  ipRouteAllTablesRaw?: string;
  ip6RouteAllTablesRaw?: string;
  connectivityDumpRaw?: string;
}): K4SurfaceFlingerWebViewGreenCrossEvidence {
  assertAllowedCuttlefishAdbTarget({
    serial: input.serial,
    productDevice: input.productDevice,
    buildRelease: input.buildRelease,
    cpuAbi: input.cpuAbi,
  });

  if (!input.avbVersion.trim()) {
    throw new CtsVtsOracleError(
      "ERR_AVB_PROPERTY_MISSING",
      "Missing ro.boot.avb_version property on Cuttlefish target.",
    );
  }

  const hwcDisplayLine =
    input.sfDisplayIdRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.includes("HWC display 0")) ?? "";
  if (!hwcDisplayLine) {
    throw new CtsVtsOracleError(
      "ERR_SURFACEFLINGER_DISPLAY_MISSING",
      "dumpsys SurfaceFlinger --display-id missing HWC display 0.",
    );
  }
  const displayNameMatch = hwcDisplayLine.match(/displayName="([^"]+)"/);
  const displayName = displayNameMatch ? displayNameMatch[1] : "CuttlefishDisplay";

  const sizeMatch = input.wmSizeRaw.match(/(?:Override|Physical) size:\s*(\d+)x(\d+)/i);
  const densityMatch = input.wmDensityRaw.match(/(?:Override|Physical) density:\s*(\d+)/i);
  if (!sizeMatch || !densityMatch) {
    throw new CtsVtsOracleError(
      "ERR_SURFACEFLINGER_DISPLAY_MISSING",
      `Unable to parse Cuttlefish display bounds/density (size='${input.wmSizeRaw.trim()}', density='${input.wmDensityRaw.trim()}').`,
    );
  }

  const updateCurMatch = input.dumpsysWebViewUpdateRaw.match(
    /Current WebView package \(name, version\):\s*\(([^,\s]+),\s*([^)\s]+)\)/,
  );
  if (!updateCurMatch || updateCurMatch[1].trim() !== "com.android.webview") {
    throw new CtsVtsOracleError(
      "ERR_WEBVIEW_PROVIDER_INVALID",
      `Expected Current WebView package com.android.webview; got '${input.dumpsysWebViewUpdateRaw.trim()}'.`,
    );
  }
  const webViewVersionName = updateCurMatch[2].trim();
  const majorMatch = webViewVersionName.match(/^(\d+)\./);
  const webViewMajorVersion = majorMatch ? Number(majorMatch[1]) : 0;
  if (!Number.isFinite(webViewMajorVersion) || webViewMajorVersion < MIN_WEBVIEW_MAJOR_VERSION) {
    throw new CtsVtsOracleError(
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      `WebView major version must be >= ${MIN_WEBVIEW_MAJOR_VERSION}; got '${webViewVersionName}'.`,
    );
  }

  const dirtyFalse = /WebView package dirty:\s*false/i.test(input.dumpsysWebViewUpdateRaw);
  const validInstalled = /Valid package com\.android\.webview\b[^\r\n]*installed\/enabled/i.test(
    input.dumpsysWebViewUpdateRaw,
  );
  const relrosMatch = input.dumpsysWebViewUpdateRaw.match(/Number of relros finished:\s*(\d+)/i);
  const relrosFinished = relrosMatch ? Number(relrosMatch[1]) : 0;
  if (!dirtyFalse || !validInstalled || relrosFinished < 1) {
    throw new CtsVtsOracleError(
      "ERR_WEBVIEW_PROVIDER_INVALID",
      `WebView provider unhealthy (dirtyFalse=${dirtyFalse}, validInstalled=${validInstalled}, relrosFinished=${relrosFinished}).`,
    );
  }

  const greenCrossEgressOff = verifyGreenCrossRoutesEgressOff(
    input.ipRouteRaw,
    input.ip6RouteRaw,
    input.ipRouteAllTablesRaw === undefined || input.connectivityDumpRaw === undefined
      ? undefined
      : {
          ipRouteAllTablesRaw: input.ipRouteAllTablesRaw,
          ip6RouteAllTablesRaw: input.ip6RouteAllTablesRaw ?? "",
          connectivityDumpRaw: input.connectivityDumpRaw,
        },
  );

  return {
    passed: true,
    hwcDisplayLine,
    displayName,
    displayWidth: Number(sizeMatch[1]),
    displayHeight: Number(sizeMatch[2]),
    densityDpi: Number(densityMatch[1]),
    webViewPackageName: "com.android.webview",
    webViewVersionName,
    webViewMajorVersion,
    webViewProviderValid: true,
    webViewPackageDirty: false,
    relrosFinished,
    greenCrossEgressOff,
    adbSafetyBoundary: {
      serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
      productDevice: EXPECTED_CUTTLEFISH_DEVICE,
      buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      cpuAbi: EXPECTED_CUTTLEFISH_ABI,
      avbVersion: input.avbVersion.trim(),
      nonDestructiveReadOnly: true,
    },
  };
}

// ---------------------------------------------------------------------------
// Live Read-Only ADB Collector (`ssh gad adb -s 127.0.0.1:6520 ...`)
// ---------------------------------------------------------------------------

function execGadAdbText(sshHost: string, serial: string, adbArgs: string[]): string {
  assertAllowedHostAndSerial(sshHost, serial);
  return execFileSync("ssh", [sshHost, "adb", "-s", serial, ...adbArgs], {
    encoding: "utf8",
    timeout: 15000,
    maxBuffer: 16 * 1024 * 1024,
  });
}

function execGadAdbBinary(sshHost: string, serial: string, adbArgs: string[]): Buffer {
  assertAllowedHostAndSerial(sshHost, serial);
  return execFileSync("ssh", [sshHost, "adb", "-s", serial, ...adbArgs], {
    timeout: 20000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

export function collectLiveGadCtsVtsSnapshot(input: {
  sshHost: string;
  serial: string;
}): LiveCtsVtsSnapshot {
  const { sshHost, serial } = input;
  assertAllowedHostAndSerial(sshHost, serial);

  // FIRST: verify Cuttlefish target identity before reading anything else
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
  const cpuAbi = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.product.cpu.abi",
  ]).trim();
  assertAllowedCuttlefishAdbTarget({ serial, productDevice, buildRelease, cpuAbi });

  const buildFingerprint = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.build.fingerprint",
  ]).trim();
  const avbVersion = execGadAdbText(sshHost, serial, [
    "shell",
    "getprop",
    "ro.boot.avb_version",
  ]).trim();

  // Strictly read-only queries — zero files written to device
  const serviceListRaw = execGadAdbText(sshHost, serial, ["shell", "service", "list"]);
  const selinuxEnforceRaw = execGadAdbText(sshHost, serial, ["shell", "getenforce"]);
  const shellIdZRaw = execGadAdbText(sshHost, serial, ["shell", "id", "-Z"]);

  const linker64Bytes = new Uint8Array(
    execGadAdbBinary(sshHost, serial, ["exec-out", "cat", REMOTE_LINKER64_PATH]),
  );
  const libc64Bytes = new Uint8Array(
    execGadAdbBinary(sshHost, serial, ["exec-out", "cat", REMOTE_BIONIC_LIBC64_PATH]),
  );
  const ldConfigRaw = execGadAdbText(sshHost, serial, ["exec-out", "cat", REMOTE_LD_CONFIG_PATH]);

  const psRaw = execGadAdbText(sshHost, serial, ["shell", "ps", "-A", "-o", "PID,PPID,USER,NAME"]);
  const dalvikvmVersionOutput = execGadAdbText(sshHost, serial, [
    "shell",
    `${REMOTE_DALVIKVM64_PATH} -showversion 2>&1`,
  ]).trim();
  const systemApkBytes = new Uint8Array(
    execGadAdbBinary(sshHost, serial, ["exec-out", "cat", REMOTE_SYSTEM_APK_PATH]),
  );

  const sfDisplayIdRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "SurfaceFlinger",
    "--display-id",
  ]);
  const wmSizeRaw = execGadAdbText(sshHost, serial, ["shell", "wm", "size"]);
  const wmDensityRaw = execGadAdbText(sshHost, serial, ["shell", "wm", "density"]);
  const dumpsysWebViewUpdateRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "dumpsys",
    "webviewupdate",
  ]);
  const ipRouteRaw = execGadAdbText(sshHost, serial, ["shell", "ip", "route"]);
  const ip6RouteRaw = execGadAdbText(sshHost, serial, ["shell", "ip", "-6", "route"]);
  const ipRouteAllTablesRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "ip",
    "-4",
    "route",
    "show",
    "table",
    "all",
  ]);
  const ip6RouteAllTablesRaw = execGadAdbText(sshHost, serial, [
    "shell",
    "ip",
    "-6",
    "route",
    "show",
    "table",
    "all",
  ]);
  const connectivityDumpRaw = execGadAdbText(sshHost, serial, ["shell", "dumpsys", "connectivity"]);

  return {
    sshHost,
    serial,
    productDevice,
    buildRelease,
    buildFingerprint,
    cpuAbi,
    avbVersion,
    serviceListRaw,
    selinuxEnforceRaw,
    shellIdZRaw,
    linker64Bytes,
    libc64Bytes,
    ldConfigRaw,
    psRaw,
    dalvikvmVersionOutput,
    systemApkBytes,
    systemApkPath: REMOTE_SYSTEM_APK_PATH,
    sfDisplayIdRaw,
    wmSizeRaw,
    wmDensityRaw,
    dumpsysWebViewUpdateRaw,
    ipRouteRaw,
    ip6RouteRaw,
    ipRouteAllTablesRaw,
    ip6RouteAllTablesRaw,
    connectivityDumpRaw,
  };
}

// ---------------------------------------------------------------------------
// Synthetic ELF64 Builder & Fail-Closed Offline Negative Self-Checks (16)
// ---------------------------------------------------------------------------

export function buildSyntheticElf64WithPhdrs(
  phdrs: Array<{ pType: number; pFlags: number; pMemSz?: number; pAlign?: number }>,
): Uint8Array {
  const ehdrSize = 64;
  const phentsize = 56;
  const buf = Buffer.alloc(ehdrSize + phdrs.length * phentsize);
  ELF_MAGIC.copy(buf, 0);
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20); // EV_CURRENT
  buf.writeBigUInt64LE(BigInt(ehdrSize), 32); // e_phoff
  buf.writeUInt16LE(ehdrSize, 52);
  buf.writeUInt16LE(phentsize, 54);
  buf.writeUInt16LE(phdrs.length, 56);

  for (let i = 0; i < phdrs.length; i++) {
    const off = ehdrSize + i * phentsize;
    buf.writeUInt32LE(phdrs[i].pType, off);
    buf.writeUInt32LE(phdrs[i].pFlags, off + 4);
    buf.writeBigUInt64LE(BigInt(phdrs[i].pMemSz ?? 4096), off + 40);
    buf.writeBigUInt64LE(BigInt(phdrs[i].pAlign ?? 4096), off + 48);
  }
  return new Uint8Array(buf);
}

function expectOracleError(
  checkId: string,
  expectedErrorCode: string,
  fn: () => unknown,
): CtsVtsNegativeSelfCheck {
  try {
    fn();
  } catch (err) {
    if (err instanceof CtsVtsOracleError && err.code === expectedErrorCode) {
      return {
        checkId,
        expectedErrorCode,
        actualErrorCode: err.code,
        passed: true,
      };
    }
    const got = err instanceof CtsVtsOracleError ? err.code : String(err);
    throw new CtsVtsOracleError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Negative self-check '${checkId}' expected '${expectedErrorCode}' but got '${got}'.`,
    );
  }
  throw new CtsVtsOracleError(
    "ERR_NEGATIVE_SELF_CHECK_FAILED",
    `Negative self-check '${checkId}' unexpectedly succeeded instead of throwing '${expectedErrorCode}'.`,
  );
}

function expectApkGateError(checkId: string, expectedErrorCode: string, fn: () => unknown): void {
  try {
    fn();
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === expectedErrorCode) return;
    throw new CtsVtsOracleError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `APK check '${checkId}' expected '${expectedErrorCode}' but got '${String(code)}'.`,
    );
  }
  throw new CtsVtsOracleError(
    "ERR_NEGATIVE_SELF_CHECK_FAILED",
    `APK check '${checkId}' unexpectedly succeeded.`,
  );
}

export function runCtsVtsNegativeSelfChecks(): CtsVtsNegativeSelfCheck[] {
  const syntheticPhysicalSerial = [
    "adb-",
    "LXYMQR720265220",
    "-synthetic._adb-tls-connect._tcp",
  ].join("");
  const rwxElf = buildSyntheticElf64WithPhdrs([
    { pType: PT_LOAD, pFlags: PF_W | PF_X },
    { pType: PT_GNU_RELRO, pFlags: 4 },
  ]);
  const execStackElf = buildSyntheticElf64WithPhdrs([
    { pType: PT_LOAD, pFlags: 5 },
    { pType: PT_GNU_STACK, pFlags: 6 | PF_X },
    { pType: PT_GNU_RELRO, pFlags: 4 },
  ]);
  const noPtTlsElf = buildSyntheticElf64WithPhdrs([
    { pType: PT_LOAD, pFlags: 5 },
    { pType: PT_DYNAMIC, pFlags: 6 },
    { pType: PT_GNU_RELRO, pFlags: 4 },
    { pType: PT_GNU_STACK, pFlags: 6 },
  ]);
  const v1OnlyApk = buildSyntheticApkWithSigBlockV2V3({ includeV2: false, includeV3: false });

  return [
    expectOracleError("neg-01-reject-physical-adb-serial", "ERR_FORBIDDEN_ADB_SERIAL", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: syntheticPhysicalSerial,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    ),
    expectOracleError("neg-02-reject-non-vsoc-device", "ERR_CUTTLEFISH_DEVICE_MISMATCH", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: "Generic_x86_64",
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    ),
    expectOracleError("neg-03-reject-non-android-17", "ERR_CUTTLEFISH_RELEASE_MISMATCH", () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: "16",
      }),
    ),
    expectOracleError("neg-04-reject-selinux-permissive", "ERR_SELINUX_NOT_ENFORCING", () =>
      evaluateBinderSelinuxGrantDecision({
        selinuxMode: "Permissive",
        service: "SurfaceFlinger",
        capability: "kotoba.display.compose",
        grantedCapabilities: ["kotoba.display.compose"],
        callerUid: 10124,
      }),
    ),
    expectOracleError("neg-05-reject-kotoba-grant-ungranted", "ERR_KOTOBA_GRANT_DEFAULT_DENY", () =>
      evaluateBinderSelinuxGrantDecision({
        selinuxMode: "Enforcing",
        service: "package",
        capability: "kotoba.package.install",
        grantedCapabilities: [],
        callerUid: 10124,
      }),
    ),
    expectOracleError("neg-06-reject-elf64-rwx-load", "ERR_ELF64_WX_VIOLATION", () =>
      inspectElf64Binary(rwxElf, "synthetic-rwx.so"),
    ),
    expectOracleError("neg-07-reject-elf64-exec-stack", "ERR_ELF64_EXEC_STACK_FORBIDDEN", () =>
      inspectElf64Binary(execStackElf, "synthetic-execstack.so", { requireNonExecStack: true }),
    ),
    expectOracleError("neg-08-reject-missing-pt-tls", "ERR_BIONIC_PT_TLS_MISSING", () =>
      inspectElf64Binary(noPtTlsElf, "synthetic-no-tls.so", { requirePtTls: true }),
    ),
    expectOracleError(
      "neg-09-reject-non-isolated-namespace",
      "ERR_LINKER_NAMESPACE_NOT_ISOLATED",
      () =>
        parseLinkerNamespaceConfig(
          "[system]\nadditional.namespaces = com_android_art,com_android_runtime\nnamespace.default.isolated = false\n",
        ),
    ),
    expectOracleError("neg-10-reject-apk-v1-only", "ERR_APK_V1_ONLY_REFUSED", () => {
      try {
        inspectApkZipAndSigningBlock(v1OnlyApk, "self-check-v1.apk");
      } catch (err) {
        const code = (err as { code?: string })?.code ?? "ERR_APK_V1_ONLY_REFUSED";
        throw new CtsVtsOracleError(code, err instanceof Error ? err.message : String(err));
      }
    }),
    expectOracleError("neg-11-reject-webview-below-157", "ERR_WEBVIEW_VERSION_TOO_OLD", () =>
      parseK4SurfaceFlingerWebViewGreenCrossEvidence({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
        cpuAbi: EXPECTED_CUTTLEFISH_ABI,
        avbVersion: "1.4",
        sfDisplayIdRaw: 'Display 0 (HWC display 0): displayName="CrosvmDisplay"\n',
        wmSizeRaw: "Physical size: 1920x1080\n",
        wmDensityRaw: "Physical density: 160\n",
        dumpsysWebViewUpdateRaw:
          "Current WebView package (name, version): (com.android.webview, 156.0.0.1)\nWebView package dirty: false\nNumber of relros finished: 1\nValid package com.android.webview is installed/enabled\n",
        ipRouteRaw: "192.168.97.0/30 dev buried_eth0 proto kernel scope link src 192.168.97.2\n",
        ip6RouteRaw: "",
      }),
    ),
    expectOracleError(
      "neg-12-reject-greencross-default-route",
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      () =>
        verifyGreenCrossRoutesEgressOff(
          "default via 192.168.97.1 dev buried_eth0\n192.168.97.0/30 dev buried_eth0\n",
          "",
        ),
    ),
    expectOracleError("neg-13-reject-physical-score-nonzero", "ERR_PHYSICAL_GATE_VIOLATION", () =>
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
    expectOracleError(
      "neg-14-reject-recorded-6520-per-network-default-route",
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      () =>
        verifyGreenCrossRoutesEgressOff(
          RECORDED_6520_GREEN_CROSS_SHAPE.ipRouteRaw,
          RECORDED_6520_GREEN_CROSS_SHAPE.ip6RouteRaw,
          // `ip route show table all` was not recorded on 6520; only the main
          // table was, so it stands in here and the recorded
          // ConnectivityService routes alone must trip the check.
          {
            ipRouteAllTablesRaw: RECORDED_6520_GREEN_CROSS_SHAPE.ipRouteRaw,
            ip6RouteAllTablesRaw: "",
            connectivityDumpRaw: RECORDED_6520_GREEN_CROSS_SHAPE.connectivityDumpRaw,
          },
        ),
    ),
    expectOracleError(
      "neg-15-reject-policy-table-default-route",
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      () =>
        verifyGreenCrossRoutesEgressOff(
          "192.168.97.4/30 dev buried_eth0 proto kernel scope link src 192.168.97.6\n",
          "",
          {
            ipRouteAllTablesRaw:
              "default via 192.168.97.5 dev buried_eth0 table 1015 proto static mtu 1500\n",
            ip6RouteAllTablesRaw: "",
            connectivityDumpRaw: "Active default network: none\n",
          },
        ),
    ),
    expectOracleError(
      "neg-16-reject-main-table-only-verdict",
      "ERR_GREEN_CROSS_ROUTE_SOURCE_UNOBSERVED",
      () =>
        verifyGreenCrossRoutesEgressOff(
          RECORDED_6520_GREEN_CROSS_SHAPE.ipRouteRaw,
          RECORDED_6520_GREEN_CROSS_SHAPE.ip6RouteRaw,
        ),
    ),
  ];
}

// ---------------------------------------------------------------------------
// Canonical Payload & Runner
// ---------------------------------------------------------------------------

export function buildCtsVtsCanonicalPayloadForCid(
  receipt: CtsVtsOraclePayload | CtsVtsOracleReceiptOutput,
): CtsVtsOraclePayload {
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
    noMacOsGuiVerification: receipt.noMacOsGuiVerification,
    nonDestructiveReadOnly: receipt.nonDestructiveReadOnly,
    zeroPrivateKeyMaterialConfirmed: receipt.zeroPrivateKeyMaterialConfirmed,
    forbiddenTokensAbsent: receipt.forbiddenTokensAbsent,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    adrRefs: receipt.adrRefs,
    crossVerification: receipt.crossVerification,
    adbTargetGuard: receipt.adbTargetGuard,
    offlineSubsetContractBaseline: receipt.offlineSubsetContractBaseline,
    liveExecution: receipt.liveExecution,
    negativeSelfChecks: receipt.negativeSelfChecks,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export function runCtsVtsDifferentialOracleVerification(
  options: RunCtsVtsOracleOptions = {},
): CtsVtsOracleReceiptOutput {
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
    "gateK-options",
  );

  const logicalSectorBytes = options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES;
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new CtsVtsOracleError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Only 512e logical sector geometry (512 B) is permitted; got ${logicalSectorBytes}.`,
    );
  }

  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new CtsVtsOracleError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Only Android OS VM (awai-vm-android) is permitted; got '${vmKind}' (ADR-0011).`,
    );
  }

  assertAllowedHostAndSerial(sshHost, serial);

  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");

  const manifest = build7735hsP5Manifest({ repoRoot });
  const { positiveCases, negativeCases } = buildCanonicalDexDifferentialCases();
  const negativeChecks = runCtsVtsNegativeSelfChecks();

  let liveExecution: CtsVtsOracleLiveExecution;
  let passedDomainCount: 0 | 4 = 0;
  let binderServiceCount = 0;
  let selinuxEnforcing = false;
  let bionicPtTlsVerified = false;
  let linkerNamespaceIsolated = false;
  let dalvikvmArtVerified = false;
  let liveApkV2V3Verified = false;
  let webView157Healthy = false;
  let greenCrossDefaultRouteAbsent = false;

  if (mode === "live-gad-cuttlefish") {
    const collector = options.liveCollectorOverride ?? collectLiveGadCtsVtsSnapshot;
    const snapshot = collector({ sshHost, serial });

    assertAllowedCuttlefishAdbTarget({
      serial: snapshot.serial,
      productDevice: snapshot.productDevice,
      buildRelease: snapshot.buildRelease,
      cpuAbi: snapshot.cpuAbi,
    });

    const k1 = parseK1BinderSelinuxGrantEvidence({
      serviceListRaw: snapshot.serviceListRaw,
      selinuxEnforceRaw: snapshot.selinuxEnforceRaw,
      shellIdZRaw: snapshot.shellIdZRaw,
    });
    const k2 = parseK2BionicLinkerPtTlsEvidence({
      linker64Bytes: snapshot.linker64Bytes,
      libc64Bytes: snapshot.libc64Bytes,
      ldConfigRaw: snapshot.ldConfigRaw,
    });
    const k3 = parseK3ZygoteArtApkEvidence({
      psRaw: snapshot.psRaw,
      dalvikvmVersionOutput: snapshot.dalvikvmVersionOutput,
      systemApkBytes: snapshot.systemApkBytes,
      systemApkPath: snapshot.systemApkPath,
    });
    const k4 = parseK4SurfaceFlingerWebViewGreenCrossEvidence({
      serial: snapshot.serial,
      productDevice: snapshot.productDevice,
      buildRelease: snapshot.buildRelease,
      cpuAbi: snapshot.cpuAbi,
      avbVersion: snapshot.avbVersion,
      sfDisplayIdRaw: snapshot.sfDisplayIdRaw,
      wmSizeRaw: snapshot.wmSizeRaw,
      wmDensityRaw: snapshot.wmDensityRaw,
      dumpsysWebViewUpdateRaw: snapshot.dumpsysWebViewUpdateRaw,
      ipRouteRaw: snapshot.ipRouteRaw,
      ip6RouteRaw: snapshot.ip6RouteRaw,
      ipRouteAllTablesRaw: snapshot.ipRouteAllTablesRaw,
      ip6RouteAllTablesRaw: snapshot.ip6RouteAllTablesRaw,
      connectivityDumpRaw: snapshot.connectivityDumpRaw,
    });

    liveExecution = {
      executed: true,
      status: "live-cuttlefish-cts-vts-subset-verified",
      nonDestructiveReadOnly: true,
      targetIdentity: {
        sshHost: snapshot.sshHost,
        serial: snapshot.serial,
        productDevice: snapshot.productDevice,
        buildRelease: snapshot.buildRelease,
        buildFingerprint: snapshot.buildFingerprint,
        cpuAbi: snapshot.cpuAbi,
        avbVersion: snapshot.avbVersion,
      },
      k1BinderSelinuxGrant: k1,
      k2BionicLinkerPtTls: k2,
      k3ZygoteArtApk: k3,
      k4SurfaceFlingerWebViewGreenCross: k4,
      verifiedSurfaceIds: [...CTS_VTS_ORACLE_SURFACE_IDS],
    };

    passedDomainCount = 4;
    binderServiceCount = k1.serviceCount;
    selinuxEnforcing = true;
    bionicPtTlsVerified = k2.libc64.hasPtTls;
    linkerNamespaceIsolated = k2.defaultNamespaceIsolated;
    dalvikvmArtVerified = true;
    liveApkV2V3Verified = k3.liveSystemApk.hasV2Scheme && k3.liveSystemApk.hasV3Scheme;
    webView157Healthy = k4.webViewMajorVersion >= MIN_WEBVIEW_MAJOR_VERSION;
    greenCrossDefaultRouteAbsent = k4.greenCrossEgressOff.defaultRouteAbsent;
  } else {
    liveExecution = {
      executed: false,
      status: "dry-run-not-executed",
      nonDestructiveReadOnly: true,
      targetIdentity: null,
      k1BinderSelinuxGrant: null,
      k2BionicLinkerPtTls: null,
      k3ZygoteArtApk: null,
      k4SurfaceFlingerWebViewGreenCross: null,
      verifiedSurfaceIds: [],
    };
  }

  const payload: CtsVtsOraclePayload = {
    schema: CTS_VTS_ORACLE_RECEIPT_SCHEMA,
    cidType: CTS_VTS_ORACLE_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "cuttlefish",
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
    noMacOsGuiVerification: true,
    nonDestructiveReadOnly: true,
    zeroPrivateKeyMaterialConfirmed: true,
    forbiddenTokensAbsent: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1052", "KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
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
      requiredCpuAbi: EXPECTED_CUTTLEFISH_ABI,
      strictRefusalOnOtherSerials: true,
    },
    offlineSubsetContractBaseline: {
      subsetDomainCount: 4,
      dexOpcodeCount: 16,
      dexPositiveCaseCount: positiveCases.length,
      dexNegativeCaseCount: negativeCases.length,
      requiredBinderServicesCount: REQUIRED_BINDER_SERVICES.length,
      requiredLinkerNamespacesCount: REQUIRED_LINKER_NAMESPACES.length,
    },
    liveExecution,
    negativeSelfChecks: {
      allPassed: true,
      count: negativeChecks.length,
      checks: negativeChecks,
    },
    summary: {
      gateId: "K",
      passed: true,
      subsetDomainCount: 4,
      passedDomainCount,
      verifiedSurfaceIds: [...liveExecution.verifiedSurfaceIds],
      binderServiceCount,
      selinuxEnforcing,
      bionicPtTlsVerified,
      linkerNamespaceIsolated,
      dalvikvmArtVerified,
      liveApkV2V3Verified,
      webView157Healthy,
      greenCrossDefaultRouteAbsent,
      negativeSelfCheckCount: negativeChecks.length,
      nonDestructiveReadOnly: true,
      zeroPrivateKeyMaterialConfirmed: true,
      forbiddenTokensAbsent: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      mode === "live-gad-cuttlefish"
        ? `Gate K live read-only CTS/VTS subset differential oracle verified on gad Android 17 Cuttlefish (${EXPECTED_CUTTLEFISH_DEVICE}, ${ALLOWED_GAD_CUTTLEFISH_SERIAL}): 4/4 subset domains passed (K1 ${binderServiceCount} Binder services + SELinux Enforcing + kotoba.grant default-deny; K2 linker64 W^X/RELRO + libc.so PT_TLS + isolated linker namespaces; K3 Zygote64/system_server + ART dalvikvm64 + BookmarkProvider.apk v2/v3; K4 SurfaceFlinger HWC display 0 + WebView ${liveExecution.k4SurfaceFlingerWebViewGreenCross!.webViewVersionName} + Green-Cross default-route absent). Strictly pre-hardware: evidenceLevel='cuttlefish', physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true (KOTOBA-296 / KOTOBA-1052).`
        : "Gate K offline dry-run verified 16 fail-closed negative self-checks covering ADB serial/device/release guards, SELinux/kotoba.grant default-deny, Bionic ELF64 W^X/PT_TLS/namespace isolation, APK v1-only refusal, WebView 157 floor, Green-Cross egress-off over the main table, every routing table and ConnectivityService per-network routes (including the recorded 6520 shape), and KOTOBA-296 ceiling without contacting gad. Live CTS/VTS subset execution requires --mode live-gad-cuttlefish.",
  };

  assertForbiddenTokensAbsentFromCtsVtsReceipt(payload);

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const output: CtsVtsOracleReceiptOutput = {
    receiptCid: cid,
    receiptCidType: CTS_VTS_ORACLE_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertForbiddenTokensAbsentFromCtsVtsReceipt(output);
  return output;
}

// ---------------------------------------------------------------------------
// Post-Seal Verifier
// ---------------------------------------------------------------------------

export function verifyCtsVtsDifferentialOracleReceipt(
  receipt: CtsVtsOracleReceiptOutput,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  passedDomainCount: 0 | 4;
  binderServiceCount: number;
  verifiedSurfaceCount: number;
  greenCrossAllRouteSourcesObserved: boolean;
  countedSurfaceIds: string[];
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== CTS_VTS_ORACLE_RECEIPT_SCHEMA) {
    throw new CtsVtsOracleError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${CTS_VTS_ORACLE_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  assertForbiddenTokensAbsentFromCtsVtsReceipt(receipt);
  assertStrictCuttlefishPhysicalGate(receipt, "gateK-receipt");

  if (receipt.vmKind !== "awai-vm-android" || receipt.noLinuxVmPremise !== true) {
    throw new CtsVtsOracleError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Gate K receipt violates ADR-0011 Android OS VM invariant.",
    );
  }
  if (receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES || receipt.reject4Kn !== true) {
    throw new CtsVtsOracleError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Gate K receipt violates 512e logical sector invariant.",
    );
  }
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new CtsVtsOracleError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Gate K receipt violates Otehon non-fallback invariant.",
    );
  }

  if (!CIDV1_BASE32_REGEX.test(receipt.receiptCid)) {
    throw new CtsVtsOracleError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Invalid DAG-CBOR CIDv1 string: '${String(receipt.receiptCid)}'.`,
    );
  }

  const canonical = buildCtsVtsCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new CtsVtsOracleError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Gate K DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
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
    throw new CtsVtsOracleError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Gate K crossVerification bindings do not match canonical repo sources.",
    );
  }

  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < 13) {
    throw new CtsVtsOracleError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "Gate K receipt missing required 13 fail-closed negative self-checks.",
    );
  }

  if (options.requireLiveExecution) {
    const exec = receipt.liveExecution;
    if (
      receipt.mode !== "live-gad-cuttlefish" ||
      exec?.executed !== true ||
      exec.status !== "live-cuttlefish-cts-vts-subset-verified" ||
      exec.nonDestructiveReadOnly !== true ||
      !exec.targetIdentity ||
      !exec.k1BinderSelinuxGrant?.passed ||
      !exec.k2BionicLinkerPtTls?.passed ||
      !exec.k3ZygoteArtApk?.passed ||
      !exec.k4SurfaceFlingerWebViewGreenCross?.passed ||
      receipt.summary?.passedDomainCount !== 4
    ) {
      throw new CtsVtsOracleError(
        "ERR_LIVE_EXECUTION_REQUIRED",
        "Gate K committed receipt must record executed 4/4 live Cuttlefish CTS/VTS subset verification.",
      );
    }
    assertAllowedCuttlefishAdbTarget({
      serial: exec.targetIdentity.serial,
      productDevice: exec.targetIdentity.productDevice,
      buildRelease: exec.targetIdentity.buildRelease,
      cpuAbi: exec.targetIdentity.cpuAbi,
    });
    if (
      exec.k1BinderSelinuxGrant.selinuxEnforceMode !== "Enforcing" ||
      !exec.k2BionicLinkerPtTls.libc64.hasPtTls ||
      !exec.k2BionicLinkerPtTls.defaultNamespaceIsolated ||
      !exec.k3ZygoteArtApk.liveSystemApk.hasV2Scheme ||
      !exec.k3ZygoteArtApk.liveSystemApk.hasV3Scheme ||
      exec.k4SurfaceFlingerWebViewGreenCross.webViewMajorVersion < MIN_WEBVIEW_MAJOR_VERSION ||
      !exec.k4SurfaceFlingerWebViewGreenCross.greenCrossEgressOff.defaultRouteAbsent
    ) {
      throw new CtsVtsOracleError(
        "ERR_LIVE_EXECUTION_REQUIRED",
        "Gate K live receipt failed SELinux, PT_TLS/namespace, APK v2/v3, WebView 157, or Green-Cross invariants.",
      );
    }
  }

  // A receipt whose Green-Cross verdict read only the main table keeps its
  // CID, but its Green-Cross surface no longer counts (KOTOBA-1045).
  const greenCrossAllRouteSourcesObserved = greenCrossEvidenceCoversAllRouteSources(
    receipt.liveExecution.k4SurfaceFlingerWebViewGreenCross?.greenCrossEgressOff,
  );
  const countedSurfaceIds = receipt.liveExecution.verifiedSurfaceIds.filter(
    (id) => greenCrossAllRouteSourcesObserved || id !== GREEN_CROSS_SURFACE_ID,
  );

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    passedDomainCount: receipt.summary.passedDomainCount,
    binderServiceCount: receipt.summary.binderServiceCount,
    verifiedSurfaceCount: receipt.liveExecution.verifiedSurfaceIds.length,
    greenCrossAllRouteSourcesObserved,
    countedSurfaceIds,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseCtsVtsOracleCliArgs(argv: string[]): ParsedCtsVtsOracleCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (isForbiddenPhysicalHost(token)) {
      throw new CtsVtsOracleError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host/KVM (${token}).`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new CtsVtsOracleError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises are forbidden (ADR-0011).",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val) || val !== "awai-vm-android") {
        throw new CtsVtsOracleError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new CtsVtsOracleError(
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
      throw new CtsVtsOracleError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 strictly forbids bypassing requiresOwnerPhysicalGate or promoting Cuttlefish to physical acceptance.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      if (Number(raw) !== 0) {
        throw new CtsVtsOracleError(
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
        write: { type: "string" },
        "write-evidence": { type: "string" },
        out: { type: "string" },
        verify: { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CtsVtsOracleError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode =
    typeof parsed.values.mode === "string"
      ? parsed.values.mode
      : parsed.values["dry-run"]
        ? "dry-run"
        : "dry-run";
  if (rawMode !== "dry-run" && rawMode !== "live-gad-cuttlefish") {
    throw new CtsVtsOracleError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode '${rawMode}': expected 'dry-run' or 'live-gad-cuttlefish'.`,
    );
  }

  const sshHost = String(parsed.values["ssh-host"] ?? DEFAULT_SSH_HOST);
  const serial = String(parsed.values.serial ?? ALLOWED_GAD_CUTTLEFISH_SERIAL);
  assertAllowedHostAndSerial(sshHost, serial);

  const outPath =
    typeof parsed.values.write === "string"
      ? parsed.values.write
      : typeof parsed.values["write-evidence"] === "string"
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

export function runCtsVtsOracleCli(
  argv: string[],
  options: Omit<RunCtsVtsOracleOptions, "mode" | "sshHost" | "serial"> = {},
):
  | CtsVtsOracleReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      passedDomainCount: 0 | 4;
      binderServiceCount: number;
      verifiedSurfaceCount: number;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    } {
  const cli = parseCtsVtsOracleCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    assertForbiddenTokensAbsentFromCtsVtsReceipt(raw);
    const parsed = JSON.parse(raw) as CtsVtsOracleReceiptOutput;
    return verifyCtsVtsDifferentialOracleReceipt(parsed, {
      repoRoot,
      requireLiveExecution: parsed.mode === "live-gad-cuttlefish",
    });
  }

  const output = runCtsVtsDifferentialOracleVerification({
    ...options,
    repoRoot,
    mode: cli.mode,
    sshHost: cli.sshHost,
    serial: cli.serial,
  });

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    const jsonText = `${JSON.stringify(output, null, 2)}\n`;
    assertForbiddenTokensAbsentFromCtsVtsReceipt(jsonText);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, jsonText, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const result = runCtsVtsOracleCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof CtsVtsOracleError) {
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
