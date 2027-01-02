import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";

// ---------------------------------------------------------------------------
// Gate K widened CTS/VTS domains (K5-K8), KOTOBA-1045
//
// The domains were chosen from the kotoba-lang/kotoba-lang
// check-aiueos-aosp-compat-oac.bb gap data: the CompatSurfaces with the
// largest remaining gap (surface-weight-bp minus strict-compat-bp) that K1-K4
// did not yet probe and that an Android 17 Cuttlefish reference can answer
// read-only. Each domain is a list of named checks. A check is "pass" or
// "fail" only when it was measured on the live reference; anything that could
// not be measured on this reference is "not-run" with a reason and is never
// counted. The reference is AOSP on gad, so passing checks never raise the
// AIUEOS strict-compat-bp (KOTOBA-296).
// ---------------------------------------------------------------------------

export const GAP_SELECTION_SOURCE = {
  repository: "kotoba-lang/kotoba-lang",
  checker: "scripts/check-aiueos-aosp-compat-oac.bb compute",
  ontologyPath: "lang/aiueos-aosp-compat-ontology.kotoba",
  ontologyCid: "bafyreiepuy5t7cmtvtzpubun23sy27zk6qbbl5kfjpre5spe3sqcx4h5bu",
  totalRemainingGapBp: 915,
  totalStrictCompatBp: 85,
} as const;

export type WidenedCheckResult = "pass" | "fail" | "not-run";
export type WidenedDomainId = "K5" | "K6" | "K7" | "K9" | "K8";
export type WidenedDomainStatus = "pass" | "fail" | "not-run";

export interface WidenedGapSurface {
  compatSurface: string;
  surfaceWeightBp: number;
  strictCompatBp: number;
  remainingGapBp: number;
}

export interface WidenedDomainDefinition {
  domainId: WidenedDomainId;
  title: string;
  gapSurfaces: WidenedGapSurface[];
  lineage24SurfaceIds: string[];
}

function gapSurface(compatSurface: string, weight: number, strict: number): WidenedGapSurface {
  return {
    compatSurface,
    surfaceWeightBp: weight,
    strictCompatBp: strict,
    remainingGapBp: weight - strict,
  };
}

// Ranked by remaining gap bp, largest first. Values copied from the
// GAP_SELECTION_SOURCE ontology (CompatSurface :surface-weight-bp and
// :strict-compat-bp).
export const WIDENED_DOMAIN_DEFINITIONS: readonly WidenedDomainDefinition[] = [
  {
    domainId: "K5",
    title: "Linux/GKI syscall ABI, VFS and init (L3)",
    gapSurfaces: [
      gapSurface(":surface/l3-linux-syscall-compat", 45, 0),
      gapSurface(":surface/l3-vfs-proc-sys-dev-fs", 35, 0),
      gapSurface(":surface/l3-android-init-rc-netstack", 30, 0),
    ],
    lineage24SurfaceIds: ["L1.1-gki-x86_64-syscall-abi"],
  },
  {
    domainId: "K6",
    title: "Treble VINTF and AIDL HALs (L5)",
    gapSurfaces: [
      gapSurface(":surface/l5-treble-vintf-aidl-infra", 30, 0),
      gapSurface(":surface/l5-graphics-composer-audio-hal", 30, 0),
      gapSurface(":surface/l5-connectivity-sensors-power-hal", 25, 0),
    ],
    lineage24SurfaceIds: [],
  },
  {
    domainId: "K7",
    title: "system_server AMS/WMS/PMS, system apps and LineageOS SDK (L8)",
    gapSurfaces: [
      gapSurface(":surface/l8-system-server-ams-wms-pms", 30, 0),
      gapSurface(":surface/l8-lineageos24-sdk-extensions", 20, 0),
      gapSurface(":surface/l8-aosp-system-apps-providers", 20, 0),
    ],
    lineage24SurfaceIds: ["L8.1-ams-wms-window-lifecycle", "L8.2-pms-ims-power-connectivity"],
  },
  {
    domainId: "K8",
    title: "AVB 2.0 verified boot and A/B OTA (L1)",
    gapSurfaces: [
      gapSurface(":surface/l1-avb2-verified-boot", 25, 0),
      gapSurface(":surface/l1-ab-ota-recovery", 25, 0),
    ],
    lineage24SurfaceIds: ["L0.2-avb2-vbmeta-rollback", "L0.3-ab-boot-control-slot-fallback"],
  },
  {
    domainId: "K9",
    title: "Keystore2/KeyMint and Ashmem/DMA-BUF (L4)",
    gapSurfaces: [
      gapSurface(":surface/l4-keystore-keymint-trusty", 20, 0),
      gapSurface(":surface/l4-ashmem-dmabuf-shared-mem", 20, 0),
    ],
    lineage24SurfaceIds: ["L5.4-credential-cards-keystore", "L2.4-userdata-fscrypt-awai-wnfs"],
  },
];

export const WIDENED_DOMAIN_IDS: readonly WidenedDomainId[] = WIDENED_DOMAIN_DEFINITIONS.map(
  (d) => d.domainId,
);

// Only these getprop keys leave the device; every other property in the dump
// is discarded before parsing (ADR-0093: no serials or identifiers in receipts).
export const WIDENED_ALLOWED_PROPS = [
  "init.svc.servicemanager",
  "init.svc.vold",
  "init.svc.netd",
  "init.svc.logd",
  "init.svc.ueventd",
  "ro.build.version.sdk",
  "ro.lineage.version",
  "ro.lineage.build.version",
  "ro.crypto.state",
  "ro.crypto.type",
  "ro.boot.slot_suffix",
  "ro.build.ab_update",
  "ro.virtual_ab.enabled",
  "ro.boot.verifiedbootstate",
  "ro.boot.vbmeta.device_state",
  "ro.boot.vbmeta.digest",
  "ro.boot.vbmeta.hash_alg",
  "ro.boot.vbmeta.avb_version",
  "ro.boot.flash.locked",
  "ro.boot.veritymode",
] as const;

export const MIN_MMAP_MIN_ADDR = 32768;
export const MIN_VINTF_TARGET_LEVEL = 202404;
export const MIN_AIDL_HAL_INSTANCES = 40;
export const MIN_SYSTEM_PACKAGES = 100;
export const MIN_SDK_LEVEL_FOR_RELEASE_17 = 37;

const REQUIRED_FILESYSTEMS = ["erofs", "f2fs", "binder", "selinuxfs", "fuse", "incremental-fs"];
const REQUIRED_INIT_SERVICES = [
  "init.svc.servicemanager",
  "init.svc.vold",
  "init.svc.netd",
  "init.svc.logd",
  "init.svc.ueventd",
];
const REQUIRED_GRAPHICS_AUDIO_HALS = [
  "android.hardware.graphics.composer3.IComposer/default",
  "android.hardware.graphics.allocator.IAllocator/default",
  "android.hardware.audio.core.IModule/default",
];
const REQUIRED_CONNECTIVITY_SENSORS_POWER_HALS = [
  "android.hardware.power.IPower/default",
  "android.hardware.health.IHealth/default",
  "android.hardware.sensors.ISensors/default",
  "android.hardware.wifi.IWifi/default",
  "android.hardware.thermal.IThermal/default",
];
const REQUIRED_KEYMINT_STACK = [
  "android.system.keystore2.IKeystoreService/default",
  "android.hardware.security.keymint.IKeyMintDevice/default",
  "android.hardware.security.keymint.IRemotelyProvisionedComponent/default",
  "android.hardware.gatekeeper.IGatekeeper/default",
  "android.hardware.security.secureclock.ISecureClock/default",
  "android.hardware.security.sharedsecret.ISharedSecret/default",
];
const BOOT_CONTROL_HAL = "android.hardware.boot.IBootControl/default";

const NOT_RUN_LINEAGE_REASON =
  "The gad reference is AOSP Cuttlefish and carries no LineageOS SDK; a LineageOS 24 reference image is not available on gad, so this check cannot be measured here.";
const NOT_RUN_LOCKED_BOOT_REASON =
  "The gad reference boots unlocked (ro.boot.flash.locked=0); measuring a locked green boot needs a flash-lock, which this read-only oracle never does.";
const NOT_RUN_UNREADABLE_SYSCTL_REASON =
  "The unprivileged adb shell cannot read this sysctl (permission denied); reading it needs adb root, which this oracle never uses.";
const NOT_RUN_TEE_REASON =
  "Cuttlefish KeyMint runs as a virtual TA; hardware TEE key custody can only be measured on the physical 7735HS behind the owner gate (KOTOBA-296).";

export class CtsVtsWidenedDomainError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CtsVtsWidenedDomainError";
    this.code = code;
  }
}

export interface WidenedCheck {
  checkId: string;
  result: WidenedCheckResult;
  expected: string;
  observed: string;
  reason: string | null;
}

export interface WidenedCheckCounts {
  pass: number;
  fail: number;
  notRun: number;
}

export interface WidenedDomainEvidence {
  domainId: WidenedDomainId;
  title: string;
  status: WidenedDomainStatus;
  remainingGapBp: number;
  gapSurfaces: WidenedGapSurface[];
  lineage24SurfaceIds: string[];
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
}

export interface WidenedDomainsSummary {
  executed: boolean;
  domainCount: number;
  passedDomainCount: number;
  failedDomainCount: number;
  notRunDomainCount: number;
  checkCounts: WidenedCheckCounts;
  coveredRemainingGapBp: number;
  passedRemainingGapBp: number;
  verifiedLineage24SurfaceIds: string[];
  domains: WidenedDomainEvidence[];
}

export interface LiveWidenedSnapshot {
  unameRelease: string;
  unameMachine: string;
  mmapMinAddrRaw: string;
  randomizeVaSpaceRaw: string;
  kptrRestrictRaw: string;
  filesystemsRaw: string;
  mountsRaw: string;
  props: Record<string, string>;
  serviceListRaw: string;
  vendorVintfManifestRaw: string;
  vendorVintfFragmentsRaw: string;
  systemVintfDirRaw: string;
  activityProcessesRaw: string;
  windowDisplaysRaw: string;
  systemPackagesRaw: string;
  lineagePackagesCount: number;
  powerDumpRaw: string;
  dmaHeapDirRaw: string;
  ashmemDeviceRaw: string;
}

// ---------------------------------------------------------------------------
// Check helpers
// ---------------------------------------------------------------------------

function measured(checkId: string, ok: boolean, expected: string, observed: string): WidenedCheck {
  return { checkId, result: ok ? "pass" : "fail", expected, observed, reason: null };
}

function notRun(checkId: string, expected: string, observed: string, reason: string): WidenedCheck {
  return { checkId, result: "not-run", expected, observed, reason };
}

// A sysctl the shell could not read is not-run, never a pass or a fail.
function sysctlCheck(
  checkId: string,
  value: number | null,
  ok: (v: number) => boolean,
  expected: string,
): WidenedCheck {
  if (value === null) return notRun(checkId, expected, "unreadable", NOT_RUN_UNREADABLE_SYSCTL_REASON);
  return measured(checkId, ok(value), expected, String(value));
}

export function countWidenedChecks(checks: readonly WidenedCheck[]): WidenedCheckCounts {
  const counts: WidenedCheckCounts = { pass: 0, fail: 0, notRun: 0 };
  for (const c of checks) {
    if (c.result === "pass") counts.pass += 1;
    else if (c.result === "fail") counts.fail += 1;
    else if (c.result === "not-run") counts.notRun += 1;
    else {
      throw new CtsVtsWidenedDomainError(
        "ERR_WIDENED_CHECK_RESULT_INVALID",
        `Check '${String((c as WidenedCheck).checkId)}' has unknown result '${String((c as WidenedCheck).result)}'.`,
      );
    }
  }
  return counts;
}

// A domain passes only when at least one check ran and none failed. A domain
// whose checks are all not-run is not-run, never pass.
export function deriveWidenedDomainStatus(counts: WidenedCheckCounts): WidenedDomainStatus {
  if (counts.fail > 0) return "fail";
  if (counts.pass === 0) return "not-run";
  return "pass";
}

function parseIntStrict(raw: string): number | null {
  const t = raw.trim();
  return /^-?\d+$/.test(t) ? Number.parseInt(t, 10) : null;
}

export function parseGetpropDump(raw: string): Record<string, string> {
  const allowed = new Set<string>(WIDENED_ALLOWED_PROPS);
  const out: Record<string, string> = {};
  for (const key of WIDENED_ALLOWED_PROPS) out[key] = "";
  for (const line of raw.split(/\r?\n/)) {
    const m = /^\[([^\]]+)\]: \[(.*)\]$/.exec(line.trim());
    if (m && allowed.has(m[1])) out[m[1]] = m[2];
  }
  return out;
}

export function parseServiceListNames(serviceListRaw: string): Set<string> {
  const names = new Set<string>();
  for (const line of serviceListRaw.split(/\r?\n/)) {
    const m = /^\s*\d+\s+([^:\s]+):/.exec(line);
    if (m) names.add(m[1]);
  }
  return names;
}

interface MountEntry {
  device: string;
  mountPoint: string;
  fsType: string;
  options: string[];
}

export function parseProcMounts(raw: string): MountEntry[] {
  const out: MountEntry[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length >= 4) out.push({ device: f[0], mountPoint: f[1], fsType: f[2], options: f[3].split(",") });
  }
  return out;
}

function firstMount(mounts: MountEntry[], mountPoint: string, notFsType?: string): MountEntry | null {
  return mounts.find((m) => m.mountPoint === mountPoint && m.fsType !== notFsType) ?? null;
}

function missingFrom(required: readonly string[], present: Set<string>): string[] {
  return required.filter((r) => !present.has(r));
}

function listPresence(required: readonly string[], present: Set<string>): string {
  const missing = missingFrom(required, present);
  return missing.length === 0 ? `all ${required.length} present` : `missing: ${missing.join(", ")}`;
}

// ---------------------------------------------------------------------------
// Domain parsers (pure; unit-tested with synthetic snapshots)
// ---------------------------------------------------------------------------

export function evaluateK5SyscallVfsInit(s: LiveWidenedSnapshot): WidenedCheck[] {
  const release = s.unameRelease.trim();
  const machine = s.unameMachine.trim();
  const mmapMin = parseIntStrict(s.mmapMinAddrRaw);
  const aslr = parseIntStrict(s.randomizeVaSpaceRaw);
  const kptr = parseIntStrict(s.kptrRestrictRaw);
  const filesystems = new Set(
    s.filesystemsRaw
      .split(/\r?\n/)
      .map((l) => l.trim().split(/\s+/).pop() ?? "")
      .filter((x) => x.length > 0),
  );
  const mounts = parseProcMounts(s.mountsRaw);
  const root = firstMount(mounts, "/", "rootfs");
  const data = firstMount(mounts, "/data");
  const proc = firstMount(mounts, "/proc");
  const initStates = REQUIRED_INIT_SERVICES.map((k) => `${k}=${s.props[k] ?? ""}`);
  const initAllRunning = REQUIRED_INIT_SERVICES.every((k) => s.props[k] === "running");

  return [
    measured(
      "k5-gki-kmi-release",
      /^\d+\.\d+\.\d+-android\d+-/.test(release),
      "uname -r matches <x.y.z>-android<N>- (GKI KMI release)",
      release,
    ),
    measured("k5-syscall-abi-machine", machine === "x86_64", "uname -m == x86_64", machine),
    sysctlCheck("k5-mmap-min-addr", mmapMin, (v) => v >= MIN_MMAP_MIN_ADDR, `vm.mmap_min_addr >= ${MIN_MMAP_MIN_ADDR}`),
    sysctlCheck("k5-aslr-full", aslr, (v) => v === 2, "kernel.randomize_va_space == 2"),
    sysctlCheck("k5-kptr-restrict", kptr, (v) => v >= 1, "kernel.kptr_restrict >= 1"),
    measured(
      "k5-vfs-required-filesystems",
      missingFrom(REQUIRED_FILESYSTEMS, filesystems).length === 0,
      `/proc/filesystems lists ${REQUIRED_FILESYSTEMS.join(", ")}`,
      listPresence(REQUIRED_FILESYSTEMS, filesystems),
    ),
    measured(
      "k5-root-erofs-ro",
      root !== null && root.fsType === "erofs" && root.options.includes("ro"),
      "/ mounted erofs ro",
      root ? `${root.fsType} ${root.options.includes("ro") ? "ro" : "rw"}` : "absent",
    ),
    measured(
      "k5-data-nosuid-nodev",
      data !== null && data.options.includes("nosuid") && data.options.includes("nodev"),
      "/data mounted nosuid,nodev",
      data
        ? `${data.fsType} nosuid=${data.options.includes("nosuid")} nodev=${data.options.includes("nodev")}`
        : "absent",
    ),
    measured(
      "k5-proc-hidepid",
      proc !== null && proc.options.some((o) => o === "hidepid=invisible" || o === "hidepid=2"),
      "/proc mounted hidepid=invisible",
      proc ? (proc.options.find((o) => o.startsWith("hidepid=")) ?? "no hidepid") : "absent",
    ),
    measured(
      "k5-init-core-services-running",
      initAllRunning,
      `${REQUIRED_INIT_SERVICES.join(", ")} == running`,
      initStates.join(" "),
    ),
  ];
}

export function evaluateK6TrebleHal(s: LiveWidenedSnapshot): WidenedCheck[] {
  const services = parseServiceListNames(s.serviceListRaw);
  const halInstances = [...services].filter((n) => /^android\.hardware\.[^/]+\/[^/]+$/.test(n));
  const targetMatch = /<manifest\b[^>]*\btarget-level="(\d+)"/.exec(s.vendorVintfManifestRaw);
  const targetLevel = targetMatch ? Number.parseInt(targetMatch[1], 10) : null;
  const typeDevice = /<manifest\b[^>]*\btype="device"/.test(s.vendorVintfManifestRaw);
  const fragments = s.vendorVintfFragmentsRaw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.endsWith(".xml"));
  const systemVintf = new Set(
    s.systemVintfDirRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0),
  );
  const matrixName = targetLevel !== null ? `compatibility_matrix.${targetLevel}.xml` : "";

  return [
    measured(
      "k6-vintf-device-manifest-target-level",
      typeDevice && targetLevel !== null && targetLevel >= MIN_VINTF_TARGET_LEVEL,
      `/vendor/etc/vintf/manifest.xml type=device target-level >= ${MIN_VINTF_TARGET_LEVEL}`,
      `type-device=${typeDevice} target-level=${String(targetLevel)}`,
    ),
    measured(
      "k6-vintf-manifest-fragments",
      fragments.length >= 1,
      "/vendor/etc/vintf/manifest/ has >= 1 XML fragment",
      `${fragments.length} fragments`,
    ),
    measured(
      "k6-framework-matrix-for-target-level",
      matrixName.length > 0 && systemVintf.has(matrixName),
      "/system/etc/vintf carries compatibility_matrix.<target-level>.xml",
      matrixName.length > 0 ? `${matrixName} present=${systemVintf.has(matrixName)}` : "no target level",
    ),
    measured(
      "k6-aidl-hal-instance-count",
      halInstances.length >= MIN_AIDL_HAL_INSTANCES,
      `>= ${MIN_AIDL_HAL_INSTANCES} android.hardware.* AIDL HAL instances registered`,
      String(halInstances.length),
    ),
    measured(
      "k6-graphics-composer-audio-hal",
      missingFrom(REQUIRED_GRAPHICS_AUDIO_HALS, services).length === 0,
      REQUIRED_GRAPHICS_AUDIO_HALS.join(", "),
      listPresence(REQUIRED_GRAPHICS_AUDIO_HALS, services),
    ),
    measured(
      "k6-connectivity-sensors-power-hal",
      missingFrom(REQUIRED_CONNECTIVITY_SENSORS_POWER_HALS, services).length === 0,
      REQUIRED_CONNECTIVITY_SENSORS_POWER_HALS.join(", "),
      listPresence(REQUIRED_CONNECTIVITY_SENSORS_POWER_HALS, services),
    ),
  ];
}

export function evaluateK7SystemServer(s: LiveWidenedSnapshot): WidenedCheck[] {
  const persistentSystem = /\*PERS\*\s+UID 1000 ProcessRecord\{[0-9a-f]+ \d+:system\/1000\}/.test(
    s.activityProcessesRaw,
  );
  const defaultDisplay = /Display: mDisplayId=0\b/.test(s.windowDisplaysRaw);
  const systemPackages = s.systemPackagesRaw
    .split(/\r?\n/)
    .filter((l) => l.trim().startsWith("package:")).length;
  const sdk = parseIntStrict(s.props["ro.build.version.sdk"] ?? "");
  const wake = /mWakefulness=(\w+)/.exec(s.powerDumpRaw)?.[1] ?? "absent";
  const lineageVersion = s.props["ro.lineage.version"] ?? "";

  const lineageVersionCheck =
    lineageVersion.length > 0
      ? measured("k7-lineage-sdk-version", true, "ro.lineage.version set", lineageVersion)
      : notRun(
          "k7-lineage-sdk-version",
          "ro.lineage.version set",
          "empty on AOSP reference",
          NOT_RUN_LINEAGE_REASON,
        );
  const lineagePackageCheck =
    s.lineagePackagesCount > 0
      ? measured(
          "k7-lineage-platform-packages",
          true,
          ">= 1 org.lineageos.* package",
          `${s.lineagePackagesCount} packages`,
        )
      : notRun(
          "k7-lineage-platform-packages",
          ">= 1 org.lineageos.* package",
          "0 packages on AOSP reference",
          NOT_RUN_LINEAGE_REASON,
        );

  return [
    measured(
      "k7-ams-persistent-system-process",
      persistentSystem,
      "dumpsys activity processes lists *PERS* UID 1000 system",
      String(persistentSystem),
    ),
    measured(
      "k7-wms-default-display",
      defaultDisplay,
      "dumpsys window displays lists mDisplayId=0",
      String(defaultDisplay),
    ),
    measured(
      "k7-pms-system-packages",
      systemPackages >= MIN_SYSTEM_PACKAGES,
      `cmd package list packages -s >= ${MIN_SYSTEM_PACKAGES}`,
      String(systemPackages),
    ),
    measured(
      "k7-sdk-level",
      sdk !== null && sdk >= MIN_SDK_LEVEL_FOR_RELEASE_17,
      `ro.build.version.sdk >= ${MIN_SDK_LEVEL_FOR_RELEASE_17}`,
      String(sdk),
    ),
    measured("k7-power-manager-awake", wake === "Awake", "dumpsys power mWakefulness=Awake", wake),
    lineageVersionCheck,
    lineagePackageCheck,
  ];
}

export function evaluateK9KeystoreDmabuf(s: LiveWidenedSnapshot): WidenedCheck[] {
  const services = parseServiceListNames(s.serviceListRaw);
  const heaps = new Set(
    s.dmaHeapDirRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0),
  );
  const mounts = parseProcMounts(s.mountsRaw);
  const data = firstMount(mounts, "/data");
  const ashmem = s.ashmemDeviceRaw.trim();

  return [
    measured(
      "k9-keystore2-keymint-stack",
      missingFrom(REQUIRED_KEYMINT_STACK, services).length === 0,
      REQUIRED_KEYMINT_STACK.join(", "),
      listPresence(REQUIRED_KEYMINT_STACK, services),
    ),
    measured(
      "k9-file-based-encryption",
      s.props["ro.crypto.type"] === "file" && s.props["ro.crypto.state"] === "encrypted",
      "ro.crypto.type=file and ro.crypto.state=encrypted",
      `type=${s.props["ro.crypto.type"] ?? ""} state=${s.props["ro.crypto.state"] ?? ""}`,
    ),
    measured(
      "k9-data-inlinecrypt",
      data !== null && data.options.includes("inlinecrypt"),
      "/data mounted with inlinecrypt",
      data ? `inlinecrypt=${data.options.includes("inlinecrypt")}` : "absent",
    ),
    measured(
      "k9-dmabuf-system-heap",
      heaps.has("system"),
      "/dev/dma_heap/system present",
      heaps.size > 0 ? [...heaps].sort().join(", ") : "absent",
    ),
    measured(
      "k9-ashmem-device",
      ashmem === "/dev/ashmem",
      "/dev/ashmem present",
      ashmem.length > 0 ? ashmem : "absent",
    ),
    notRun(
      "k9-hardware-tee-key-custody",
      "KeyMint keys held by a hardware TEE",
      "virtual Cuttlefish KeyMint",
      NOT_RUN_TEE_REASON,
    ),
  ];
}

export function evaluateK8AvbAbBoot(s: LiveWidenedSnapshot): WidenedCheck[] {
  const services = parseServiceListNames(s.serviceListRaw);
  const p = (k: string): string => s.props[k] ?? "";
  const locked = p("ro.boot.flash.locked");
  const vbState = p("ro.boot.verifiedbootstate");
  const devState = p("ro.boot.vbmeta.device_state");
  const consistent =
    (locked === "0" && vbState === "orange" && devState === "unlocked") ||
    (locked === "1" && (vbState === "green" || vbState === "yellow") && devState === "locked");
  const verity = p("ro.boot.veritymode");

  const lockedGreen =
    locked === "1"
      ? measured(
          "k8-locked-green-boot",
          vbState === "green",
          "locked device boots green",
          `locked=${locked} state=${vbState}`,
        )
      : notRun(
          "k8-locked-green-boot",
          "locked device boots green",
          `locked=${locked} state=${vbState}`,
          NOT_RUN_LOCKED_BOOT_REASON,
        );

  return [
    measured(
      "k8-ab-slot-suffix",
      p("ro.boot.slot_suffix") === "_a" || p("ro.boot.slot_suffix") === "_b",
      "ro.boot.slot_suffix in {_a, _b}",
      p("ro.boot.slot_suffix"),
    ),
    measured("k8-ab-update", p("ro.build.ab_update") === "true", "ro.build.ab_update=true", p("ro.build.ab_update")),
    measured(
      "k8-virtual-ab",
      p("ro.virtual_ab.enabled") === "true",
      "ro.virtual_ab.enabled=true",
      p("ro.virtual_ab.enabled"),
    ),
    measured(
      "k8-boot-control-hal",
      services.has(BOOT_CONTROL_HAL),
      `${BOOT_CONTROL_HAL} registered`,
      String(services.has(BOOT_CONTROL_HAL)),
    ),
    measured(
      "k8-vbmeta-digest-sha256",
      /^[0-9a-f]{64}$/.test(p("ro.boot.vbmeta.digest")) && p("ro.boot.vbmeta.hash_alg") === "sha256",
      "ro.boot.vbmeta.digest is 64 hex and hash_alg=sha256",
      `digest-hex64=${/^[0-9a-f]{64}$/.test(p("ro.boot.vbmeta.digest"))} hash_alg=${p("ro.boot.vbmeta.hash_alg")}`,
    ),
    measured(
      "k8-avb-version-1x",
      /^1\.\d+$/.test(p("ro.boot.vbmeta.avb_version")),
      "ro.boot.vbmeta.avb_version is 1.x",
      p("ro.boot.vbmeta.avb_version"),
    ),
    measured(
      "k8-verified-boot-state-consistency",
      consistent,
      "unlocked => orange/unlocked; locked => green|yellow/locked",
      `locked=${locked} state=${vbState} device_state=${devState}`,
    ),
    measured(
      "k8-dm-verity-enforcing",
      verity === "enforcing" || verity === "eio",
      "ro.boot.veritymode in {enforcing, eio}",
      verity.length > 0 ? verity : "absent",
    ),
    lockedGreen,
  ];
}

const DOMAIN_EVALUATORS: Record<WidenedDomainId, (s: LiveWidenedSnapshot) => WidenedCheck[]> = {
  K5: evaluateK5SyscallVfsInit,
  K6: evaluateK6TrebleHal,
  K7: evaluateK7SystemServer,
  K8: evaluateK8AvbAbBoot,
  K9: evaluateK9KeystoreDmabuf,
};

function sumCounts(a: WidenedCheckCounts, b: WidenedCheckCounts): WidenedCheckCounts {
  return { pass: a.pass + b.pass, fail: a.fail + b.fail, notRun: a.notRun + b.notRun };
}

function domainGap(def: WidenedDomainDefinition): number {
  return def.gapSurfaces.reduce((acc, g) => acc + g.remainingGapBp, 0);
}

function summarize(domains: WidenedDomainEvidence[], executed: boolean): WidenedDomainsSummary {
  let checkCounts: WidenedCheckCounts = { pass: 0, fail: 0, notRun: 0 };
  for (const d of domains) checkCounts = sumCounts(checkCounts, d.counts);
  const passed = domains.filter((d) => d.status === "pass");
  return {
    executed,
    domainCount: domains.length,
    passedDomainCount: passed.length,
    failedDomainCount: domains.filter((d) => d.status === "fail").length,
    notRunDomainCount: domains.filter((d) => d.status === "not-run").length,
    checkCounts,
    coveredRemainingGapBp: domains.reduce((acc, d) => acc + d.remainingGapBp, 0),
    passedRemainingGapBp: passed.reduce((acc, d) => acc + d.remainingGapBp, 0),
    verifiedLineage24SurfaceIds: passed.flatMap((d) => d.lineage24SurfaceIds),
    domains,
  };
}

export function evaluateWidenedDomains(snapshot: LiveWidenedSnapshot): WidenedDomainsSummary {
  const domains = WIDENED_DOMAIN_DEFINITIONS.map((def): WidenedDomainEvidence => {
    const checks = DOMAIN_EVALUATORS[def.domainId](snapshot);
    const counts = countWidenedChecks(checks);
    return {
      domainId: def.domainId,
      title: def.title,
      status: deriveWidenedDomainStatus(counts),
      remainingGapBp: domainGap(def),
      gapSurfaces: def.gapSurfaces.map((g) => ({ ...g })),
      lineage24SurfaceIds: [...def.lineage24SurfaceIds],
      counts,
      checks,
    };
  });
  return summarize(domains, true);
}

// Dry-run: nothing contacted gad, so every domain is not-run with zero checks.
export function buildNotExecutedWidenedDomains(): WidenedDomainsSummary {
  const domains = WIDENED_DOMAIN_DEFINITIONS.map(
    (def): WidenedDomainEvidence => ({
      domainId: def.domainId,
      title: def.title,
      status: "not-run",
      remainingGapBp: domainGap(def),
      gapSurfaces: def.gapSurfaces.map((g) => ({ ...g })),
      lineage24SurfaceIds: [...def.lineage24SurfaceIds],
      counts: { pass: 0, fail: 0, notRun: 0 },
      checks: [],
    }),
  );
  return summarize(domains, false);
}

// Recomputes every count, status and gap from the recorded checks so a stored
// receipt cannot claim more than its checks show.
export function verifyWidenedDomainsSummary(summary: WidenedDomainsSummary): void {
  if (!summary || !Array.isArray(summary.domains)) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_SUMMARY_INVALID", "widenedDomains is missing.");
  }
  const ids = summary.domains.map((d) => d.domainId).join(",");
  if (ids !== WIDENED_DOMAIN_IDS.join(",")) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_SUMMARY_INVALID",
      `widenedDomains must list ${WIDENED_DOMAIN_IDS.join(",")} in order; got ${ids}.`,
    );
  }
  for (const d of summary.domains) {
    const def = WIDENED_DOMAIN_DEFINITIONS.find((x) => x.domainId === d.domainId)!;
    const counts = countWidenedChecks(d.checks);
    const status = summary.executed ? deriveWidenedDomainStatus(counts) : "not-run";
    if (!summary.executed && d.checks.length > 0) {
      throw new CtsVtsWidenedDomainError(
        "ERR_WIDENED_COUNT_INFLATION",
        `Domain ${d.domainId} records checks although the oracle did not execute.`,
      );
    }
    for (const c of d.checks) {
      if (c.result === "not-run" && (typeof c.reason !== "string" || c.reason.length === 0)) {
        throw new CtsVtsWidenedDomainError(
          "ERR_WIDENED_NOT_RUN_WITHOUT_REASON",
          `Check ${c.checkId} is not-run without a reason.`,
        );
      }
      if (c.result !== "not-run" && c.reason !== null) {
        throw new CtsVtsWidenedDomainError(
          "ERR_WIDENED_COUNT_INFLATION",
          `Measured check ${c.checkId} must not carry a not-run reason.`,
        );
      }
    }
    if (
      d.counts.pass !== counts.pass ||
      d.counts.fail !== counts.fail ||
      d.counts.notRun !== counts.notRun ||
      d.status !== status ||
      d.remainingGapBp !== domainGap(def) ||
      JSON.stringify(d.lineage24SurfaceIds) !== JSON.stringify(def.lineage24SurfaceIds)
    ) {
      throw new CtsVtsWidenedDomainError(
        "ERR_WIDENED_COUNT_INFLATION",
        `Domain ${d.domainId} counts, status or gap do not match its recorded checks.`,
      );
    }
  }
  const recomputed = summarize(summary.domains, summary.executed);
  if (JSON.stringify({ ...recomputed, domains: null }) !== JSON.stringify({ ...summary, domains: null })) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "widenedDomains totals do not match the per-domain checks.",
    );
  }
}

// ---------------------------------------------------------------------------
// Live read-only collector (`ssh gad adb -s 127.0.0.1:6520 shell ...`)
// The caller has already locked host, serial and Cuttlefish identity.
// ---------------------------------------------------------------------------

export type GadAdbTextFn = (adbArgs: string[]) => string;

function tolerant(run: GadAdbTextFn, adbArgs: string[]): string {
  try {
    return run(adbArgs);
  } catch {
    return "";
  }
}

export function collectLiveWidenedSnapshot(run: GadAdbTextFn): LiveWidenedSnapshot {
  const lineagePackagesRaw = tolerant(run, ["shell", "cmd", "package", "list", "packages", "org.lineageos"]);
  return {
    unameRelease: run(["shell", "uname", "-r"]),
    unameMachine: run(["shell", "uname", "-m"]),
    mmapMinAddrRaw: tolerant(run, ["shell", "cat", "/proc/sys/vm/mmap_min_addr"]),
    randomizeVaSpaceRaw: tolerant(run, ["shell", "cat", "/proc/sys/kernel/randomize_va_space"]),
    kptrRestrictRaw: tolerant(run, ["shell", "cat", "/proc/sys/kernel/kptr_restrict"]),
    filesystemsRaw: run(["shell", "cat", "/proc/filesystems"]),
    mountsRaw: run(["shell", "cat", "/proc/mounts"]),
    props: parseGetpropDump(run(["shell", "getprop"])),
    serviceListRaw: run(["shell", "service", "list"]),
    vendorVintfManifestRaw: tolerant(run, ["shell", "cat", "/vendor/etc/vintf/manifest.xml"]),
    vendorVintfFragmentsRaw: tolerant(run, ["shell", "ls", "/vendor/etc/vintf/manifest"]),
    systemVintfDirRaw: tolerant(run, ["shell", "ls", "/system/etc/vintf"]),
    activityProcessesRaw: run(["shell", "dumpsys", "activity", "processes"]),
    windowDisplaysRaw: run(["shell", "dumpsys", "window", "displays"]),
    systemPackagesRaw: run(["shell", "cmd", "package", "list", "packages", "-s"]),
    lineagePackagesCount: lineagePackagesRaw
      .split(/\r?\n/)
      .filter((l) => l.trim().startsWith("package:org.lineageos")).length,
    powerDumpRaw: run(["shell", "dumpsys", "power"]),
    dmaHeapDirRaw: tolerant(run, ["shell", "ls", "/dev/dma_heap"]),
    ashmemDeviceRaw: tolerant(run, ["shell", "ls", "/dev/ashmem"]),
  };
}

export function makeGadAdbTextFn(sshHost: string, serial: string): GadAdbTextFn {
  return (adbArgs: string[]) =>
    execFileSync("ssh", [sshHost, "adb", "-s", serial, ...adbArgs], {
      encoding: "utf8",
      timeout: 30000,
      maxBuffer: 32 * 1024 * 1024,
    });
}

// ---------------------------------------------------------------------------
// Synthetic reference snapshot (offline self-checks and unit tests only)
// ---------------------------------------------------------------------------

export function buildSyntheticWidenedSnapshot(): LiveWidenedSnapshot {
  const props: Record<string, string> = {};
  for (const k of WIDENED_ALLOWED_PROPS) props[k] = "";
  Object.assign(props, {
    "init.svc.servicemanager": "running",
    "init.svc.vold": "running",
    "init.svc.netd": "running",
    "init.svc.logd": "running",
    "init.svc.ueventd": "running",
    "ro.build.version.sdk": "37",
    "ro.crypto.state": "encrypted",
    "ro.crypto.type": "file",
    "ro.boot.slot_suffix": "_a",
    "ro.build.ab_update": "true",
    "ro.virtual_ab.enabled": "true",
    "ro.boot.verifiedbootstate": "orange",
    "ro.boot.vbmeta.device_state": "unlocked",
    "ro.boot.vbmeta.digest": "a".repeat(64),
    "ro.boot.vbmeta.hash_alg": "sha256",
    "ro.boot.vbmeta.avb_version": "1.2",
    "ro.boot.flash.locked": "0",
    "ro.boot.veritymode": "enforcing",
  });
  const hals = [
    ...REQUIRED_GRAPHICS_AUDIO_HALS,
    ...REQUIRED_CONNECTIVITY_SENSORS_POWER_HALS,
    ...REQUIRED_KEYMINT_STACK,
    BOOT_CONTROL_HAL,
  ];
  for (let i = 0; hals.length < MIN_AIDL_HAL_INSTANCES + 4; i += 1) {
    hals.push(`android.hardware.synthetic${i}.ISynthetic/default`);
  }
  const serviceListRaw = [
    `Found ${hals.length} services:`,
    ...hals.map((h, i) => `${i}\t${h}: [${h.replace(/\/.*$/, "")}]`),
  ].join("\n");
  return {
    unameRelease: "6.18.32-android17-5-g0000000000000-ab00000000\n",
    unameMachine: "x86_64\n",
    mmapMinAddrRaw: "32768\n",
    randomizeVaSpaceRaw: "2\n",
    kptrRestrictRaw: "2\n",
    filesystemsRaw: REQUIRED_FILESYSTEMS.map((f) => `nodev\t${f}`).join("\n"),
    mountsRaw: [
      "proc /proc proc rw,relatime,gid=3009,hidepid=invisible 0 0",
      "/dev/block/dm-1 / erofs ro,seclabel,nodev,relatime 0 0",
      "/dev/block/dm-10 /data f2fs rw,lazytime,seclabel,nosuid,nodev,noatime,inlinecrypt 0 0",
    ].join("\n"),
    props,
    serviceListRaw,
    vendorVintfManifestRaw: '<manifest version="9.0" type="device" target-level="202604">\n</manifest>\n',
    vendorVintfFragmentsRaw: "android.hardware.sensors-multihal.xml\nmapper.minigbm.xml\n",
    systemVintfDirRaw: "compatibility_matrix.202604.xml\nmanifest.xml\n",
    activityProcessesRaw: "  *PERS* UID 1000 ProcessRecord{23b651c 862:system/1000}\n",
    windowDisplaysRaw: "  Display: mDisplayId=0 (organized)\n",
    systemPackagesRaw: Array.from({ length: MIN_SYSTEM_PACKAGES + 5 }, (_, i) => `package:com.android.synthetic${i}`).join(
      "\n",
    ),
    lineagePackagesCount: 0,
    powerDumpRaw: "  mWakefulness=Awake\n",
    dmaHeapDirRaw: "system\nsystem-uncached\n",
    ashmemDeviceRaw: "/dev/ashmem\n",
  };
}

// ---------------------------------------------------------------------------
// Gate K widened-domain child receipt (DAG-CBOR CIDv1)
//
// K1-K4 keep their own committed receipt. The widened domains are measured on
// a stock Android 17 Cuttlefish reference with a recorded image hash, verity
// enforcing and an unprivileged adb shell, and sealed in this child receipt.
// ---------------------------------------------------------------------------

export const CTS_VTS_WIDENED_RECEIPT_SCHEMA = "aiueos.7735hs-cts-vts-widened-receipt.v1" as const;
// Same CID kind as the K1-K4 receipt: both are Gate K CTS/VTS oracle receipts.
export const CTS_VTS_WIDENED_RECEIPT_CID_TYPE = ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_WIDENED_EVIDENCE_REL = "docs/evidence/7735hs-cts-vts-widened-20261229.json" as const;
export const LEGACY_WIDENED_EVIDENCE_REL = "docs/evidence/7735hs-cts-vts-widened-20261218.json" as const;
export const BASELINE_GATE_K_EVIDENCE_REL = "docs/evidence/7735hs-cts-vts-oracle-20261216.json" as const;
export const WIDENED_DEFAULT_SSH_HOST = "gad@gad" as const;
// 6520 is the shared instance; 6521 is the per-session isolated instance 2.
export const WIDENED_ALLOWED_SERIALS: readonly string[] = ["127.0.0.1:6520", "127.0.0.1:6521"];
export const WIDENED_REQUIRED_DEVICE = "vsoc_x86_64_only" as const;
// Owned LineageOS 24 / Awai OS Cuttlefish builds report vsoc_x86_64; stock Google
// AOSP CI builds report vsoc_x86_64_only. Both are x86_64 Android 17 Cuttlefish.
export const WIDENED_ALLOWED_DEVICES: readonly string[] = ["vsoc_x86_64_only", "vsoc_x86_64"];
export const WIDENED_REQUIRED_RELEASE = "17" as const;
export const WIDENED_REQUIRED_ABI = "x86_64" as const;
export const WIDENED_REQUIRED_SHELL_CONTEXT = "u:r:shell:s0" as const;
export const REFERENCE_IMAGE_FILES = [
  "boot.img",
  "init_boot.img",
  "vendor_boot.img",
  "vbmeta.img",
  "vbmeta_system.img",
  "super.img",
] as const;
export const WIDENED_NEGATIVE_SELF_CHECK_COUNT = 8;

const FORBIDDEN_HOST_TOKENS = ["7735hs", "comet", "physical", "lab-lan"];
const FORBIDDEN_SERIAL_TOKENS = ["_adb-tls-connect", "adb-tls", "usb:", "emulator-"];
const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const SAFE_SSH_HOST_RE = /^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$/;

export interface WidenedTargetIdentity {
  sshHost: string;
  serial: string;
  productDevice: string;
  buildRelease: string;
  buildFingerprint: string;
  cpuAbi: string;
  shellSecurityContext: string;
  adbdRoot: boolean;
  verityMode: string;
}

// fetchedImageSha256: hashed right after `cvd fetch`, before assemble_cvd.
// bootedImageSha256: hashed at measurement time. assemble_cvd rewrites the
// vbmeta images, so those are listed in changedByAssembly; the system images
// (boot, init_boot, vendor_boot, super) must be unchanged.
export interface WidenedReferenceImage {
  buildId: string;
  buildTarget: string;
  fetchedImageSha256: Record<string, string>;
  bootedImageSha256: Record<string, string>;
  changedByAssembly: string[];
  systemImagesUnchangedFromFetch: boolean;
}

export const SYSTEM_IMAGE_FILES = ["boot.img", "init_boot.img", "vendor_boot.img", "super.img"] as const;

export interface WidenedNegativeSelfCheck {
  checkId: string;
  expectedErrorCode: string;
  actualErrorCode: string;
  passed: true;
}

export interface CtsVtsWidenedPayload {
  schema: typeof CTS_VTS_WIDENED_RECEIPT_SCHEMA;
  cidType: typeof CTS_VTS_WIDENED_RECEIPT_CID_TYPE;
  gateId: "K";
  mode: "dry-run" | "live-gad-cuttlefish";
  evidenceLevel: "cuttlefish";
  vmKind: "awai-vm-android";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  devicePassCounted: false;
  requiresOwnerPhysicalGate: true;
  nonDestructiveReadOnly: true;
  noDeviceFlashed: true;
  strictCompatBpUnchanged: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  baselineGateKReceiptCid: string;
  gapSelection: {
    source: typeof GAP_SELECTION_SOURCE;
    rankedBy: "remaining-gap-bp-descending";
    domainIds: string[];
  };
  targetIdentity: WidenedTargetIdentity | null;
  referenceImage: WidenedReferenceImage | null;
  widenedDomains: WidenedDomainsSummary;
  negativeSelfChecks: { allPassed: true; count: number; checks: WidenedNegativeSelfCheck[] };
  note: string;
}

export interface CtsVtsWidenedReceipt extends CtsVtsWidenedPayload {
  receiptCid: string;
  receiptCidType: typeof CTS_VTS_WIDENED_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

function lowerHas(raw: string, tokens: readonly string[]): boolean {
  const l = raw.toLowerCase();
  return tokens.some((t) => l.includes(t));
}

export function assertWidenedHostAndSerial(sshHost: string, serial: string): void {
  if (
    !SAFE_SSH_HOST_RE.test(sshHost) ||
    sshHost.startsWith("-") ||
    lowerHas(sshHost, FORBIDDEN_HOST_TOKENS) ||
    lowerHas(sshHost, RETIRED_LINUX_VM_TOKENS)
  ) {
    throw new CtsVtsWidenedDomainError("ERR_FORBIDDEN_PHYSICAL_HOST", `Refused host '${sshHost}'.`);
  }
  const t = serial.trim();
  if (!WIDENED_ALLOWED_SERIALS.includes(t) || lowerHas(t, FORBIDDEN_SERIAL_TOKENS)) {
    throw new CtsVtsWidenedDomainError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      `Only ${WIDENED_ALLOWED_SERIALS.join(" / ")} on gad are permitted; refused '${t}'.`,
    );
  }
}

// The reference must be the Android 17 Cuttlefish with an unprivileged adb
// shell: a root adbd measures a different system (same rule as K1).
export function assertWidenedTargetIdentity(id: WidenedTargetIdentity): void {
  assertWidenedHostAndSerial(id.sshHost, id.serial);
  if (!WIDENED_ALLOWED_DEVICES.includes(id.productDevice) || id.cpuAbi !== WIDENED_REQUIRED_ABI) {
    throw new CtsVtsWidenedDomainError(
      "ERR_CUTTLEFISH_DEVICE_MISMATCH",
      `Expected ${WIDENED_ALLOWED_DEVICES.join(" or ")}/${WIDENED_REQUIRED_ABI}, got ${id.productDevice}/${id.cpuAbi}.`,
    );
  }
  if (id.buildRelease !== WIDENED_REQUIRED_RELEASE) {
    throw new CtsVtsWidenedDomainError(
      "ERR_CUTTLEFISH_RELEASE_MISMATCH",
      `Expected Android ${WIDENED_REQUIRED_RELEASE}, got '${id.buildRelease}'.`,
    );
  }
  if (id.shellSecurityContext !== WIDENED_REQUIRED_SHELL_CONTEXT || id.adbdRoot) {
    throw new CtsVtsWidenedDomainError(
      "ERR_SELINUX_CONTEXT_INVALID",
      `Expected unprivileged shell '${WIDENED_REQUIRED_SHELL_CONTEXT}', got '${id.shellSecurityContext}' (adbdRoot=${id.adbdRoot}).`,
    );
  }
}

function parseSha256Sums(raw: string): { hashes: Record<string, string>; missing: string[] } {
  const found: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const m = /^([0-9a-f]{64})\s+\*?(?:.*\/)?([A-Za-z0-9_.-]+)$/.exec(line.trim());
    if (m && (REFERENCE_IMAGE_FILES as readonly string[]).includes(m[2])) found[m[2]] = m[1];
  }
  const hashes: Record<string, string> = {};
  for (const f of REFERENCE_IMAGE_FILES) if (found[f]) hashes[f] = found[f];
  return { hashes, missing: REFERENCE_IMAGE_FILES.filter((f) => !found[f]) };
}

export function parseReferenceImageProvenance(
  fetchedSha256sumRaw: string,
  bootedSha256sumRaw: string,
  fetcherConfigRaw: string,
): WidenedReferenceImage {
  const fetched = parseSha256Sums(fetchedSha256sumRaw);
  const booted = parseSha256Sums(bootedSha256sumRaw);
  const missing = [...new Set([...fetched.missing, ...booted.missing])];
  const ids = [...fetcherConfigRaw.matchAll(/"build_id"\s*:\s*"([A-Za-z0-9._-]+)"/g)].map((m) => m[1]);
  const targets = [...fetcherConfigRaw.matchAll(/"build_target"\s*:\s*"([A-Za-z0-9_.-]+)"/g)].map(
    (m) => m[1],
  );
  if (missing.length > 0 || ids.length === 0) {
    throw new CtsVtsWidenedDomainError(
      "ERR_REFERENCE_IMAGE_UNRECORDED",
      `Reference image provenance incomplete (missing: ${missing.join(", ") || "none"}; build id: ${ids.length > 0}).`,
    );
  }
  const changedByAssembly = REFERENCE_IMAGE_FILES.filter((f) => fetched.hashes[f] !== booted.hashes[f]);
  const systemUnchanged = SYSTEM_IMAGE_FILES.every((f) => !changedByAssembly.includes(f));
  if (!systemUnchanged) {
    throw new CtsVtsWidenedDomainError(
      "ERR_REFERENCE_IMAGE_MODIFIED",
      `System images changed after fetch: ${changedByAssembly.join(", ")}; the reference is not stock.`,
    );
  }
  return {
    buildId: ids[0],
    buildTarget: targets.find((t) => /cf_(?:phone_)?x86_64/.test(t)) ?? "",
    fetchedImageSha256: fetched.hashes,
    bootedImageSha256: booted.hashes,
    changedByAssembly,
    systemImagesUnchangedFromFetch: true,
  };
}

function sshText(sshHost: string, args: string[], timeout = 30000): string {
  return execFileSync("ssh", [sshHost, ...args], {
    encoding: "utf8",
    timeout,
    maxBuffer: 32 * 1024 * 1024,
  });
}

export function collectReferenceImageProvenance(sshHost: string, dir: string): WidenedReferenceImage {
  if (!/^\/dev\/shm\/[A-Za-z0-9._/-]+$/.test(dir) || dir.includes("..")) {
    throw new CtsVtsWidenedDomainError(
      "ERR_REFERENCE_IMAGE_UNRECORDED",
      `Reference image dir must be a plain /dev/shm path on gad; got '${dir}'.`,
    );
  }
  const fetched = sshText(sshHost, ["cat", `${dir}/../image-sha256.txt`]);
  const booted = sshText(sshHost, ["sha256sum", ...REFERENCE_IMAGE_FILES.map((f) => `${dir}/${f}`)], 600000);
  let cfg = "";
  try {
    cfg = sshText(sshHost, ["cat", `${dir}/fetcher_config.json`]);
  } catch {
    cfg = sshText(sshHost, ["cat", `${dir}/image-provenance.json`]);
  }
  return parseReferenceImageProvenance(fetched, booted, cfg);
}

export function collectWidenedTargetIdentity(sshHost: string, serial: string): WidenedTargetIdentity {
  assertWidenedHostAndSerial(sshHost, serial);
  const run = makeGadAdbTextFn(sshHost, serial);
  const prop = (k: string): string => run(["shell", "getprop", k]).trim();
  return {
    sshHost,
    serial,
    productDevice: prop("ro.product.device"),
    buildRelease: prop("ro.build.version.release"),
    buildFingerprint: prop("ro.build.fingerprint"),
    cpuAbi: prop("ro.product.cpu.abi"),
    shellSecurityContext: run(["shell", "id", "-Z"]).trim(),
    adbdRoot: prop("service.adb.root") === "1",
    verityMode: prop("ro.boot.veritymode"),
  };
}

function expectWidenedError(checkId: string, code: string, fn: () => unknown): WidenedNegativeSelfCheck {
  try {
    fn();
  } catch (err) {
    if (err instanceof CtsVtsWidenedDomainError && err.code === code) {
      return { checkId, expectedErrorCode: code, actualErrorCode: err.code, passed: true };
    }
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Self-check ${checkId} expected ${code}, got ${err instanceof CtsVtsWidenedDomainError ? err.code : String(err)}.`,
    );
  }
  throw new CtsVtsWidenedDomainError(
    "ERR_NEGATIVE_SELF_CHECK_FAILED",
    `Self-check ${checkId} unexpectedly succeeded instead of ${code}.`,
  );
}

function expectCheckFail(
  checkId: string,
  target: string,
  evaluate: (s: LiveWidenedSnapshot) => WidenedCheck[],
  mutate: (s: LiveWidenedSnapshot) => void,
): WidenedNegativeSelfCheck {
  const snap = buildSyntheticWidenedSnapshot();
  const before = evaluate(snap).find((c) => c.checkId === target)?.result;
  mutate(snap);
  const after = evaluate(snap).find((c) => c.checkId === target)?.result;
  if (before !== "pass" || after !== "fail") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Self-check ${checkId} expected ${target} pass->fail, got ${String(before)}->${String(after)}.`,
    );
  }
  return {
    checkId,
    expectedErrorCode: "ERR_WIDENED_CHECK_FAILED",
    actualErrorCode: "ERR_WIDENED_CHECK_FAILED",
    passed: true,
  };
}

function syntheticIdentity(): WidenedTargetIdentity {
  return {
    sshHost: WIDENED_DEFAULT_SSH_HOST,
    serial: "127.0.0.1:6521",
    productDevice: WIDENED_REQUIRED_DEVICE,
    buildRelease: WIDENED_REQUIRED_RELEASE,
    buildFingerprint: "synthetic",
    cpuAbi: WIDENED_REQUIRED_ABI,
    shellSecurityContext: WIDENED_REQUIRED_SHELL_CONTEXT,
    adbdRoot: false,
    verityMode: "enforcing",
  };
}

export function runWidenedNegativeSelfChecks(): WidenedNegativeSelfCheck[] {
  return [
    expectWidenedError("wneg-01-reject-physical-adb-serial", "ERR_FORBIDDEN_ADB_SERIAL", () =>
      assertWidenedHostAndSerial("gad", "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp"),
    ),
    expectWidenedError("wneg-02-reject-root-adb-shell", "ERR_SELINUX_CONTEXT_INVALID", () =>
      assertWidenedTargetIdentity({ ...syntheticIdentity(), shellSecurityContext: "u:r:su:s0", adbdRoot: true }),
    ),
    expectWidenedError("wneg-03-reject-non-android-17", "ERR_CUTTLEFISH_RELEASE_MISMATCH", () =>
      assertWidenedTargetIdentity({ ...syntheticIdentity(), buildRelease: "16" }),
    ),
    expectWidenedError("wneg-04-reject-unrecorded-reference-image", "ERR_REFERENCE_IMAGE_UNRECORDED", () =>
      parseReferenceImageProvenance("", "", "{}"),
    ),
    expectCheckFail("wneg-05-reject-non-gki-kernel-release", "k5-gki-kmi-release", evaluateK5SyscallVfsInit, (s) => {
      s.unameRelease = "6.18.32-generic";
    }),
    expectCheckFail("wneg-06-reject-dm-verity-disabled", "k8-dm-verity-enforcing", evaluateK8AvbAbBoot, (s) => {
      s.props["ro.boot.veritymode"] = "disabled";
    }),
    expectWidenedError("wneg-07-reject-not-run-counted-as-pass", "ERR_WIDENED_COUNT_INFLATION", () => {
      const summary = evaluateWidenedDomains(buildSyntheticWidenedSnapshot());
      const d = summary.domains.find((x) => x.domainId === "K7")!;
      d.counts = { pass: d.counts.pass + d.counts.notRun, fail: d.counts.fail, notRun: 0 };
      verifyWidenedDomainsSummary(summary);
    }),
    expectWidenedError("wneg-08-reject-not-run-without-reason", "ERR_WIDENED_NOT_RUN_WITHOUT_REASON", () => {
      const summary = evaluateWidenedDomains(buildSyntheticWidenedSnapshot());
      summary.domains.flatMap((d) => d.checks).find((c) => c.result === "not-run")!.reason = null;
      verifyWidenedDomainsSummary(summary);
    }),
  ];
}

export interface RunWidenedOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  referenceImageDir?: string;
  identityOverride?: WidenedTargetIdentity;
  snapshotOverride?: LiveWidenedSnapshot;
  referenceImageOverride?: WidenedReferenceImage;
}

function readBaselineGateKCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, BASELINE_GATE_K_EVIDENCE_REL), "utf8");
  const cid = (JSON.parse(raw) as { receiptCid?: unknown }).receiptCid;
  if (typeof cid !== "string" || !/^bafyrei[a-z2-7]{52}$/.test(cid)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "Baseline Gate K receipt CID missing.");
  }
  return cid;
}

function canonicalPayload(r: CtsVtsWidenedPayload): CtsVtsWidenedPayload {
  return {
    schema: r.schema,
    cidType: r.cidType,
    gateId: r.gateId,
    mode: r.mode,
    evidenceLevel: r.evidenceLevel,
    vmKind: r.vmKind,
    physicalScorePct: r.physicalScorePct,
    strictHardwareVerified: r.strictHardwareVerified,
    physicalAcceptanceClaimed: r.physicalAcceptanceClaimed,
    devicePassCounted: r.devicePassCounted,
    requiresOwnerPhysicalGate: r.requiresOwnerPhysicalGate,
    nonDestructiveReadOnly: r.nonDestructiveReadOnly,
    noDeviceFlashed: r.noDeviceFlashed,
    strictCompatBpUnchanged: r.strictCompatBpUnchanged,
    handanTocScope: r.handanTocScope,
    linearRefs: r.linearRefs,
    baselineGateKReceiptCid: r.baselineGateKReceiptCid,
    gapSelection: r.gapSelection,
    targetIdentity: r.targetIdentity,
    referenceImage: r.referenceImage,
    widenedDomains: r.widenedDomains,
    negativeSelfChecks: r.negativeSelfChecks,
    note: r.note,
  };
}

export function sealCtsVtsWidenedPayload(payload: CtsVtsWidenedPayload): CtsVtsWidenedReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalPayload(payload) as unknown as DagCborValue,
  );
  return {
    receiptCid: cid,
    receiptCidType: CTS_VTS_WIDENED_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };
}

export function runCtsVtsWidenedDomains(options: RunWidenedOptions = {}): CtsVtsWidenedReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? WIDENED_DEFAULT_SSH_HOST;
  const serial = options.serial ?? "127.0.0.1:6521";
  assertWidenedHostAndSerial(sshHost, serial);
  const negativeChecks = runWidenedNegativeSelfChecks();

  let targetIdentity: WidenedTargetIdentity | null = null;
  let referenceImage: WidenedReferenceImage | null = null;
  let widenedDomains = buildNotExecutedWidenedDomains();

  if (mode === "live-gad-cuttlefish") {
    targetIdentity = options.identityOverride ?? collectWidenedTargetIdentity(sshHost, serial);
    assertWidenedTargetIdentity(targetIdentity);
    referenceImage =
      options.referenceImageOverride ??
      (options.referenceImageDir
        ? collectReferenceImageProvenance(sshHost, options.referenceImageDir)
        : null);
    if (!referenceImage) {
      throw new CtsVtsWidenedDomainError(
        "ERR_REFERENCE_IMAGE_UNRECORDED",
        "Live widened run needs --reference-image-dir so the stock image hash is recorded.",
      );
    }
    const snapshot = options.snapshotOverride ?? collectLiveWidenedSnapshot(makeGadAdbTextFn(sshHost, serial));
    widenedDomains = evaluateWidenedDomains(snapshot);
  }

  const counts = widenedDomains.domains
    .map((d) => `${d.domainId} ${d.status} ${d.counts.pass}/${d.counts.fail}/${d.counts.notRun}`)
    .join(", ");
  const payload: CtsVtsWidenedPayload = {
    schema: CTS_VTS_WIDENED_RECEIPT_SCHEMA,
    cidType: CTS_VTS_WIDENED_RECEIPT_CID_TYPE,
    gateId: "K",
    mode,
    evidenceLevel: "cuttlefish",
    vmKind: "awai-vm-android",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    devicePassCounted: false,
    requiresOwnerPhysicalGate: true,
    nonDestructiveReadOnly: true,
    noDeviceFlashed: true,
    strictCompatBpUnchanged: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1052", "KOTOBA-296"],
    baselineGateKReceiptCid: readBaselineGateKCid(repoRoot),
    gapSelection: {
      source: GAP_SELECTION_SOURCE,
      rankedBy: "remaining-gap-bp-descending",
      domainIds: [...WIDENED_DOMAIN_IDS],
    },
    targetIdentity,
    referenceImage,
    widenedDomains,
    negativeSelfChecks: { allPassed: true, count: negativeChecks.length, checks: negativeChecks },
    note:
      mode === "live-gad-cuttlefish"
        ? `Gate K widened CTS/VTS domains measured read-only on a stock Android 17 Cuttlefish (${serial}, build ${referenceImage!.buildId}, unprivileged shell, verity ${targetIdentity!.verityMode}): ${counts} (pass/fail/not-run; not-run is never counted). Reference-only evidence: AIUEOS strict-compat-bp is unchanged, physicalScorePct=0, strictHardwareVerified=false, devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).`
        : `Gate K widened-domain dry-run: ${negativeChecks.length} fail-closed self-checks passed without contacting gad; K5-K9 are not-run with zero counted checks.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealCtsVtsWidenedPayload(payload);
}

export function verifyCtsVtsWidenedReceipt(
  receipt: CtsVtsWidenedReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): { verified: true; receiptCid: string; verifiedLineage24SurfaceIds: string[]; summary: WidenedDomainsSummary } {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  if (!receipt || receipt.schema !== CTS_VTS_WIDENED_RECEIPT_SCHEMA || receipt.cidType !== CTS_VTS_WIDENED_RECEIPT_CID_TYPE) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_INVALID_SCHEMA", "Not a Gate K widened-domain receipt.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  if (
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.devicePassCounted !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.strictCompatBpUnchanged !== true ||
    receipt.evidenceLevel !== "cuttlefish" ||
    receipt.vmKind !== "awai-vm-android"
  ) {
    throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", "Widened receipt breaks the KOTOBA-296 boundary.");
  }
  const recomputed = computeDagCborCidV1(canonicalPayload(receipt) as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_CID_MISMATCH", `CID mismatch: stored ${receipt.receiptCid}, recomputed ${recomputed.cid}.`);
  }
  if (receipt.baselineGateKReceiptCid !== readBaselineGateKCid(repoRoot)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "Baseline Gate K receipt CID does not match the committed K1-K4 receipt.");
  }
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < WIDENED_NEGATIVE_SELF_CHECK_COUNT) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Widened receipt lacks its fail-closed self-checks.");
  }
  verifyWidenedDomainsSummary(receipt.widenedDomains);
  const live = receipt.mode === "live-gad-cuttlefish";
  if (live !== receipt.widenedDomains.executed) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "widenedDomains.executed must match the receipt mode.");
  }
  if (live) {
    assertWidenedTargetIdentity(receipt.targetIdentity!);
    const ri = receipt.referenceImage;
    if (!ri || ri.systemImagesUnchangedFromFetch !== true) {
      throw new CtsVtsWidenedDomainError("ERR_REFERENCE_IMAGE_UNRECORDED", "Live widened receipt lacks the stock image record.");
    }
    const asSums = (h: Record<string, string>): string =>
      REFERENCE_IMAGE_FILES.map((f) => `${h[f] ?? ""}  ${f}`).join("\n");
    const re = parseReferenceImageProvenance(
      asSums(ri.fetchedImageSha256),
      asSums(ri.bootedImageSha256),
      `{"build_id": "${ri.buildId}"}`,
    );
    if (JSON.stringify(re.changedByAssembly) !== JSON.stringify(ri.changedByAssembly)) {
      throw new CtsVtsWidenedDomainError("ERR_REFERENCE_IMAGE_MODIFIED", "changedByAssembly does not match the recorded hashes.");
    }
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Committed widened receipt must be a live run.");
  }
  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    verifiedLineage24SurfaceIds: [...receipt.widenedDomains.verifiedLineage24SurfaceIds],
    summary: receipt.widenedDomains,
  };
}

export function runCtsVtsWidenedCli(argv: string[]): unknown {
  const parsed = parseArgs({
    args: argv,
    strict: true,
    allowPositionals: false,
    options: {
      mode: { type: "string", default: "dry-run" },
      "ssh-host": { type: "string", default: WIDENED_DEFAULT_SSH_HOST },
      serial: { type: "string", default: "127.0.0.1:6521" },
      "reference-image-dir": { type: "string" },
      out: { type: "string" },
      verify: { type: "string" },
    },
  });
  const v = parsed.values;
  if (typeof v.verify === "string") {
    const r = JSON.parse(readFileSync(resolve(v.verify), "utf8")) as CtsVtsWidenedReceipt;
    return verifyCtsVtsWidenedReceipt(r, { requireLiveExecution: r.mode === "live-gad-cuttlefish" });
  }
  if (v.mode !== "dry-run" && v.mode !== "live-gad-cuttlefish") {
    throw new CtsVtsWidenedDomainError("ERR_UNKNOWN_MODE", `Unsupported --mode '${String(v.mode)}'.`);
  }
  const receipt = runCtsVtsWidenedDomains({
    mode: v.mode,
    sshHost: String(v["ssh-host"]),
    serial: String(v.serial),
    ...(typeof v["reference-image-dir"] === "string" ? { referenceImageDir: v["reference-image-dir"] } : {}),
  });
  if (typeof v.out === "string") {
    const abs = resolve(v.out);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
  }
  return receipt;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    process.stdout.write(`${JSON.stringify(runCtsVtsWidenedCli(process.argv.slice(2)), null, 2)}\n`);
  } catch (err) {
    const code = err instanceof CtsVtsWidenedDomainError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = err instanceof CtsVtsWidenedDomainError ? 2 : 1;
  }
}
