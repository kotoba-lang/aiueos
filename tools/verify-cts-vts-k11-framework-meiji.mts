// Gate K / K11 Framework/LineageOS 24 & L9 Awai/Manimani Parity Verifier
// (KOTOBA-1051, KOTOBA-1045, KOTOBA-1052, KOTOBA-296).
//
// Strictly read-only differential oracle verifier measured on an isolated
// per-session Awai OS / LineageOS 24 Android 17 Cuttlefish instance on gad
// (never shared 127.0.0.1:6520, never macOS).
//
// - Metadata/hashes only: screencap PNG is parsed in memory on gad and never
//   written to disk or committed.
// - Never runs `dumpsys notification --noredact`; only checks service presence.
// - Honest fail-closed reporting: absent Meiji L9 packages (`network.awai.home`,
//   `network.awai.store`, `network.itonami.app`) or missing Awai FS / WNFS
//   mounts/services are recorded as `fail` (or `not-run` if inspection is
//   denied), never faked into `pass`.
// - Reference-only evidence: physicalScorePct=0, strictHardwareVerified=false,
//   devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";
import {
  MIN_WEBVIEW_MAJOR_VERSION,
  RECORDED_6520_GREEN_CROSS_SHAPE,
} from "./verify-cts-vts-differential-oracle.mts";
import {
  assertWidenedHostAndSerial,
  assertWidenedTargetIdentity,
  BASELINE_GATE_K_EVIDENCE_REL,
  countWidenedChecks,
  CtsVtsWidenedDomainError,
  deriveWidenedDomainStatus,
  parseReferenceImageProvenance,
  REFERENCE_IMAGE_FILES,
  WIDENED_DEFAULT_SSH_HOST,
  type WidenedCheck,
  type WidenedCheckCounts,
  type WidenedDomainStatus,
  type WidenedReferenceImage,
  type WidenedTargetIdentity,
} from "./verify-cts-vts-widened-domains.mts";

export const K11_FRAMEWORK_MEIJI_RECEIPT_SCHEMA =
  "aiueos.7735hs-cts-vts-k11-framework-meiji-receipt.v1" as const;
export const K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_K11_FRAMEWORK_MEIJI_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json" as const;
export const K11_NEGATIVE_SELF_CHECK_COUNT = 6;

export const K11_CHECK_IDS = [
  "k11-system-server-core-services",
  "k11-system-server-dumpsys-health",
  "k11-surfaceflinger-hwc-display-topology",
  "k11-inputflinger-device-topology",
  "k11-screencap-metadata-hash-only",
  "k11-lineageos24-sdk-and-packages",
  "k11-webview-provider-157",
  "k11-namespace-selinux-grant-boundary",
  "k11-meiji-awai-home-package",
  "k11-meiji-awai-store-package",
  "k11-meiji-itonami-manimani-package",
  "k11-awai-fs-wnfs-mount-boundary",
] as const;

export const K11_CORE_SYSTEM_SERVICES = [
  "activity",
  "window",
  "package",
  "notification",
  "display",
  "input",
  "audio",
  "mount",
  "storaged",
  "connectivity",
] as const;

export const K11_MEIJI_PACKAGES = {
  awaiHome: "network.awai.home",
  awaiStore: "network.awai.store",
  itonamiManimani: "network.itonami.app",
} as const;

export const K11_DEFAULT_REMOTE_NODE_BIN = "/home/gad/.local/bin/node" as const;

export function resolveK11RemoteNodeBin(sshHost: string): string {
  return sshHost.startsWith("root@") ? "/root/.local/bin/node" : K11_DEFAULT_REMOTE_NODE_BIN;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

export interface K11ScreencapMeta {
  byteLength: number;
  magic: boolean;
  width: number;
  height: number;
  bitDepth: number;
  colorType: number;
  ihdrCrcOk: boolean;
  iend: boolean;
  sha256: string;
}

export interface K11Snapshot {
  serviceCount: number;
  missingCoreServices: string[];
  amsPersistentSystemFound: boolean;
  displayDumpOk: boolean;
  audioDumpOk: boolean;
  connectivityDumpOk: boolean;
  notificationServiceDumpOk: boolean;
  sfHwcDisplay0Found: boolean;
  sfDisplayLine: string;
  wmSize: string;
  wmDensity: string;
  sfLayerCount: number;
  sfLayerListSha256: string;
  inputReaderPresent: boolean;
  inputDispatcherPresent: boolean;
  inputDeviceCount: number;
  inputDevicesSha256: string;
  screencap: K11ScreencapMeta;
  lineageVersion: string;
  lineageBuildVersion: string;
  lineagePackageCount: number;
  webViewPackageName: string;
  webViewVersionName: string;
  webViewInstalled: boolean;
  webViewValid: boolean;
  webViewDirty: boolean;
  webViewRelrosFinished: number;
  selinuxEnforce: string;
  shellContext: string;
  shellUid: string;
  adbdRoot: boolean;
  dataMountNosuidNodev: boolean;
  procHidepidInvisible: boolean;
  awaiHomeInstalled: boolean;
  awaiStoreInstalled: boolean;
  itonamiManimaniInstalled: boolean;
  launcher3Installed: boolean;
  systemUiInstalled: boolean;
  mountsReadable: boolean;
  awaiFsMountOrServiceCount: number;
}

export interface K11NegativeSelfCheck {
  checkId: string;
  expected: string;
  actual: string;
  passed: true;
}

export interface K11FrameworkMeijiPayload {
  schema: typeof K11_FRAMEWORK_MEIJI_RECEIPT_SCHEMA;
  cidType: typeof K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE;
  gateId: "K";
  domainId: "K11";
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
  shared6520Touched: false;
  zeroRawScreenshotCommitted: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  baselineGateKReceiptCid: string;
  targetIdentity: WidenedTargetIdentity | null;
  referenceImage: WidenedReferenceImage | null;
  screencapMeta: K11ScreencapMeta | null;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
  negativeSelfChecks: { allPassed: true; count: number; checks: K11NegativeSelfCheck[] };
  note: string;
}

export interface K11FrameworkMeijiReceipt extends K11FrameworkMeijiPayload {
  receiptCid: string;
  receiptCidType: typeof K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

// ---------------------------------------------------------------------------
// Pure Check Evaluators (honest: never throw or fake on absent features)
// ---------------------------------------------------------------------------

function measured(checkId: string, ok: boolean, expected: string, observed: string): WidenedCheck {
  return { checkId, result: ok ? "pass" : "fail", expected, observed, reason: null };
}

function notRun(checkId: string, expected: string, reason: string): WidenedCheck {
  return { checkId, result: "not-run", expected, observed: "not observed", reason };
}

export function evaluateK11FrameworkMeijiChecks(s: K11Snapshot): WidenedCheck[] {
  const coreSvcOk = s.missingCoreServices.length === 0 && s.serviceCount > 0;
  const dumpsysHealthOk =
    s.amsPersistentSystemFound &&
    s.displayDumpOk &&
    s.audioDumpOk &&
    s.connectivityDumpOk &&
    s.notificationServiceDumpOk;
  const sfOk =
    s.sfHwcDisplay0Found &&
    /^\d+x\d+$/.test(s.wmSize) &&
    /^\d+$/.test(s.wmDensity) &&
    s.sfLayerCount >= 1 &&
    SHA256_HEX.test(s.sfLayerListSha256);
  const inputOk =
    s.inputReaderPresent &&
    s.inputDispatcherPresent &&
    s.inputDeviceCount >= 1 &&
    SHA256_HEX.test(s.inputDevicesSha256);
  const sc = s.screencap;
  const screencapOk =
    sc.magic === true &&
    sc.ihdrCrcOk === true &&
    sc.iend === true &&
    sc.width > 0 &&
    sc.height > 0 &&
    sc.byteLength > 0 &&
    SHA256_HEX.test(sc.sha256);
  const lineageOk =
    s.lineageVersion.startsWith("24.0-") &&
    s.lineageBuildVersion === "24.0" &&
    s.lineagePackageCount >= 1;
  const webViewMajor = Number(s.webViewVersionName.split(".")[0] ?? "0");
  const webViewOk =
    s.webViewPackageName === "com.android.webview" &&
    s.webViewInstalled === true &&
    s.webViewValid === true &&
    s.webViewDirty === false &&
    s.webViewRelrosFinished >= 1 &&
    Number.isInteger(webViewMajor) &&
    webViewMajor >= MIN_WEBVIEW_MAJOR_VERSION;
  const boundaryOk =
    s.selinuxEnforce === "Enforcing" &&
    s.shellContext === "u:r:shell:s0" &&
    s.shellUid === "2000" &&
    s.adbdRoot === false &&
    s.dataMountNosuidNodev === true &&
    s.procHidepidInvisible === true;

  const awaiFsCheck: WidenedCheck = !s.mountsReadable
    ? notRun(
        "k11-awai-fs-wnfs-mount-boundary",
        "Awai FS / WNFS mount or Binder service present",
        "Unprivileged adb shell could not read /proc/mounts; mount boundary cannot be verified here.",
      )
    : measured(
        "k11-awai-fs-wnfs-mount-boundary",
        s.awaiFsMountOrServiceCount >= 1,
        ">= 1 Awai FS / WNFS mount in /proc/mounts or service in service list",
        `awaiFsOrWnfsEntries=${s.awaiFsMountOrServiceCount} (rc147 reference carries standard erofs/f2fs/fuse only)`,
      );

  return [
    measured(
      "k11-system-server-core-services",
      coreSvcOk,
      `all ${K11_CORE_SYSTEM_SERVICES.length} SystemServer core services registered (${K11_CORE_SYSTEM_SERVICES.join(", ")})`,
      coreSvcOk
        ? `${K11_CORE_SYSTEM_SERVICES.length}/${K11_CORE_SYSTEM_SERVICES.length} registered (${s.serviceCount} total services)`
        : `missing: ${s.missingCoreServices.join(", ")} (${s.serviceCount} total services)`,
    ),
    measured(
      "k11-system-server-dumpsys-health",
      dumpsysHealthOk,
      "*PERS* UID 1000 system process + sanitized display/audio/connectivity/notification service dumps healthy",
      `amsPersSystem=${String(s.amsPersistentSystemFound)}, display=${String(s.displayDumpOk)}, audio=${String(s.audioDumpOk)}, connectivity=${String(s.connectivityDumpOk)}, notification=${String(s.notificationServiceDumpOk)}`,
    ),
    measured(
      "k11-surfaceflinger-hwc-display-topology",
      sfOk,
      "HWC display 0 present, valid wm size/density, >= 1 SurfaceFlinger layer, sanitized layer-list SHA-256",
      `hwc0=${String(s.sfHwcDisplay0Found)}, size=${s.wmSize}, density=${s.wmDensity}, layers=${s.sfLayerCount}, layersSha256=${s.sfLayerListSha256.slice(0, 16)}`,
    ),
    measured(
      "k11-inputflinger-device-topology",
      inputOk,
      "Input Reader State + Input Dispatcher State present, >= 1 /dev/input/event* device, sanitized digest",
      `reader=${String(s.inputReaderPresent)}, dispatcher=${String(s.inputDispatcherPresent)}, devices=${s.inputDeviceCount}, devicesSha256=${s.inputDevicesSha256.slice(0, 16)}`,
    ),
    measured(
      "k11-screencap-metadata-hash-only",
      screencapOk,
      "in-memory PNG magic/IHDR CRC/IEND valid, positive dimensions/bytes, 64-hex SHA-256 (zero raw PNG committed)",
      `bytes=${sc.byteLength}, ${sc.width}x${sc.height}, magic=${String(sc.magic)}, crcOk=${String(sc.ihdrCrcOk)}, iend=${String(sc.iend)}, sha256=${sc.sha256.slice(0, 16)}`,
    ),
    measured(
      "k11-lineageos24-sdk-and-packages",
      lineageOk,
      "ro.lineage.version=24.0-*, ro.lineage.build.version=24.0, >= 1 org.lineageos.* package",
      `version=${s.lineageVersion || "(empty)"}, buildVersion=${s.lineageBuildVersion || "(empty)"}, lineagePackages=${s.lineagePackageCount}`,
    ),
    measured(
      "k11-webview-provider-157",
      webViewOk,
      `com.android.webview >= ${MIN_WEBVIEW_MAJOR_VERSION}, installed, valid, non-dirty, relros >= 1`,
      `pkg=${s.webViewPackageName || "(none)"}, version=${s.webViewVersionName || "(none)"}, installed=${String(s.webViewInstalled)}, valid=${String(s.webViewValid)}, dirty=${String(s.webViewDirty)}, relros=${s.webViewRelrosFinished}`,
    ),
    measured(
      "k11-namespace-selinux-grant-boundary",
      boundaryOk,
      "SELinux Enforcing, u:r:shell:s0, uid=2000, adbdRoot=false, /data nosuid+nodev, /proc hidepid=invisible",
      `enforce=${s.selinuxEnforce}, ctx=${s.shellContext}, uid=${s.shellUid}, adbdRoot=${String(s.adbdRoot)}, dataNosuidNodev=${String(s.dataMountNosuidNodev)}, procHidepidInvisible=${String(s.procHidepidInvisible)}`,
    ),
    measured(
      "k11-meiji-awai-home-package",
      s.awaiHomeInstalled,
      `${K11_MEIJI_PACKAGES.awaiHome} installed`,
      `installed=${String(s.awaiHomeInstalled)} (launcher3=${String(s.launcher3Installed)}, systemui=${String(s.systemUiInstalled)})`,
    ),
    measured(
      "k11-meiji-awai-store-package",
      s.awaiStoreInstalled,
      `${K11_MEIJI_PACKAGES.awaiStore} installed`,
      `installed=${String(s.awaiStoreInstalled)}`,
    ),
    measured(
      "k11-meiji-itonami-manimani-package",
      s.itonamiManimaniInstalled,
      `${K11_MEIJI_PACKAGES.itonamiManimani} installed`,
      `installed=${String(s.itonamiManimaniInstalled)}`,
    ),
    awaiFsCheck,
  ];
}

export function verifyK11RunCounts(
  checks: WidenedCheck[],
  counts: WidenedCheckCounts,
  status: WidenedDomainStatus,
): void {
  const actual = countWidenedChecks(checks);
  const actualStatus = deriveWidenedDomainStatus(actual);
  if (
    checks.length !== K11_CHECK_IDS.length ||
    JSON.stringify(checks.map((c) => c.checkId)) !== JSON.stringify(K11_CHECK_IDS)
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "K11 check list does not match the canonical 12 K11_CHECK_IDS.",
    );
  }
  if (
    actual.pass !== counts.pass ||
    actual.fail !== counts.fail ||
    actual.notRun !== counts.notRun ||
    actualStatus !== status
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      `K11 count mismatch: stored ${counts.pass}/${counts.fail}/${counts.notRun} (${status}), recomputed ${actual.pass}/${actual.fail}/${actual.notRun} (${actualStatus}).`,
    );
  }
  for (const c of checks) {
    if (c.result === "not-run" && (!c.reason || c.reason.trim().length < 10)) {
      throw new CtsVtsWidenedDomainError(
        "ERR_WIDENED_NOT_RUN_WITHOUT_REASON",
        `K11 check '${c.checkId}' is not-run without a reason.`,
      );
    }
  }
}

export function buildSyntheticK11Snapshot(): K11Snapshot {
  const fakeHash = "a".repeat(64);
  return {
    serviceCount: 366,
    missingCoreServices: [],
    amsPersistentSystemFound: true,
    displayDumpOk: true,
    audioDumpOk: true,
    connectivityDumpOk: true,
    notificationServiceDumpOk: true,
    sfHwcDisplay0Found: true,
    sfDisplayLine: 'Display 4619827353912518656 (HWC display 0): displayName="CrosvmDisplay"',
    wmSize: "720x1280",
    wmDensity: "320",
    sfLayerCount: 77,
    sfLayerListSha256: fakeHash,
    inputReaderPresent: true,
    inputDispatcherPresent: true,
    inputDeviceCount: 4,
    inputDevicesSha256: fakeHash,
    screencap: {
      byteLength: 71382,
      magic: true,
      width: 720,
      height: 1280,
      bitDepth: 8,
      colorType: 6,
      ihdrCrcOk: true,
      iend: true,
      sha256: fakeHash,
    },
    lineageVersion: "24.0-20261222-UNOFFICIAL-cf_phone_x86_64",
    lineageBuildVersion: "24.0",
    lineagePackageCount: 24,
    webViewPackageName: "com.android.webview",
    webViewVersionName: "157.0.8103.78",
    webViewInstalled: true,
    webViewValid: true,
    webViewDirty: false,
    webViewRelrosFinished: 2,
    selinuxEnforce: "Enforcing",
    shellContext: "u:r:shell:s0",
    shellUid: "2000",
    adbdRoot: false,
    dataMountNosuidNodev: true,
    procHidepidInvisible: true,
    awaiHomeInstalled: true,
    awaiStoreInstalled: true,
    itonamiManimaniInstalled: true,
    launcher3Installed: true,
    systemUiInstalled: true,
    mountsReadable: true,
    awaiFsMountOrServiceCount: 1,
  };
}

export function runK11NegativeSelfChecks(): K11NegativeSelfCheck[] {
  const out: K11NegativeSelfCheck[] = [];

  const missSvc = buildSyntheticK11Snapshot();
  missSvc.missingCoreServices = ["notification"];
  const r1 = evaluateK11FrameworkMeijiChecks(missSvc).find(
    (c) => c.checkId === "k11-system-server-core-services",
  )?.result;
  if (r1 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Missing service must fail.");
  }
  out.push({ checkId: "k11neg-01-missing-core-service-fails", expected: "fail", actual: r1, passed: true });

  const noInput = buildSyntheticK11Snapshot();
  noInput.inputDeviceCount = 0;
  const r2 = evaluateK11FrameworkMeijiChecks(noInput).find(
    (c) => c.checkId === "k11-inputflinger-device-topology",
  )?.result;
  if (r2 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Empty InputFlinger must fail.");
  }
  out.push({ checkId: "k11neg-02-empty-inputflinger-fails", expected: "fail", actual: r2, passed: true });

  const badPng = buildSyntheticK11Snapshot();
  badPng.screencap.magic = false;
  const r3 = evaluateK11FrameworkMeijiChecks(badPng).find(
    (c) => c.checkId === "k11-screencap-metadata-hash-only",
  )?.result;
  if (r3 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Invalid PNG magic must fail.");
  }
  out.push({ checkId: "k11neg-03-invalid-png-magic-fails", expected: "fail", actual: r3, passed: true });

  const oldWv = buildSyntheticK11Snapshot();
  oldWv.webViewVersionName = "149.0.7000.1";
  const r4 = evaluateK11FrameworkMeijiChecks(oldWv).find(
    (c) => c.checkId === "k11-webview-provider-157",
  )?.result;
  if (r4 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "WebView 149 must fail.");
  }
  out.push({ checkId: "k11neg-04-webview-149-fails", expected: "fail", actual: r4, passed: true });

  const goodChecks = evaluateK11FrameworkMeijiChecks(buildSyntheticK11Snapshot());
  let inflatedCode = "";
  try {
    verifyK11RunCounts(goodChecks, { pass: 11, fail: 0, notRun: 1 }, "pass");
  } catch (err) {
    inflatedCode = err instanceof CtsVtsWidenedDomainError ? err.code : String(err);
  }
  if (inflatedCode !== "ERR_WIDENED_COUNT_INFLATION") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Expected ERR_WIDENED_COUNT_INFLATION, got ${inflatedCode}.`,
    );
  }
  out.push({
    checkId: "k11neg-05-count-inflation-rejected",
    expected: "ERR_WIDENED_COUNT_INFLATION",
    actual: inflatedCode,
    passed: true,
  });

  let serialCode = "";
  try {
    runK11FrameworkMeijiVerifier({
      mode: "dry-run",
      serial: RECORDED_6520_GREEN_CROSS_SHAPE.serial,
      _skipSelfChecks: true,
    });
  } catch (err) {
    serialCode = err instanceof CtsVtsWidenedDomainError ? err.code : String(err);
  }
  if (serialCode !== "ERR_FORBIDDEN_ADB_SERIAL") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Expected ERR_FORBIDDEN_ADB_SERIAL for 6520, got ${serialCode}.`,
    );
  }
  out.push({
    checkId: "k11neg-06-shared-6520-refused",
    expected: "ERR_FORBIDDEN_ADB_SERIAL",
    actual: serialCode,
    passed: true,
  });

  return out;
}

// ---------------------------------------------------------------------------
// Single-SSH-Round-Trip Live Collector on gad (Metadata/Hashes Only)
// ---------------------------------------------------------------------------

function collectLiveBundleFromGad(
  sshHost: string,
  serial: string,
  imageDir: string,
): {
  targetIdentity: WidenedTargetIdentity;
  referenceImage: WidenedReferenceImage;
  snapshot: K11Snapshot;
} {
  assertWidenedHostAndSerial(sshHost, serial);
  if (serial.trim() === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
    throw new CtsVtsWidenedDomainError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      "Gate K K11 never touches the shared 127.0.0.1:6520.",
    );
  }
  if (!/^\/dev\/shm\/[A-Za-z0-9._/-]+$/.test(imageDir) || imageDir.includes("..")) {
    throw new CtsVtsWidenedDomainError(
      "ERR_REFERENCE_IMAGE_UNRECORDED",
      `Reference image dir must be a plain /dev/shm path on gad; got '${imageDir}'.`,
    );
  }

  const remoteScript = `
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { readFileSync, existsSync } = require("node:fs");
const zlib = require("node:zlib");
const serial = ${JSON.stringify(serial)};
const imgDir = ${JSON.stringify(imageDir)};
const refFiles = ${JSON.stringify([...REFERENCE_IMAGE_FILES])};
const coreSvcs = ${JSON.stringify([...K11_CORE_SYSTEM_SERVICES])};
const adb = (args, maxBuf = 32 * 1024 * 1024) => execFileSync("adb", ["-s", serial, ...args], { maxBuffer: maxBuf });
const sh = (args) => adb(["shell", ...args]).toString("utf8");
const safeSh = (args) => { try { return sh(args); } catch { return ""; } };
const prop = (k) => sh(["getprop", k]).trim();
const sha = (s) => createHash("sha256").update(s).digest("hex");

const identity = {
  sshHost: ${JSON.stringify(sshHost)},
  serial,
  productDevice: prop("ro.product.device"),
  buildRelease: prop("ro.build.version.release"),
  buildFingerprint: prop("ro.build.fingerprint"),
  cpuAbi: prop("ro.product.cpu.abi"),
  shellSecurityContext: sh(["id", "-Z"]).trim(),
  adbdRoot: prop("service.adb.root") === "1",
  verityMode: prop("ro.boot.veritymode"),
};

const fetchedRaw = readFileSync(imgDir + "/../image-sha256.txt", "utf8");
const bootedRaw = execFileSync("sha256sum", refFiles.map((f) => imgDir + "/" + f), { encoding: "utf8", timeout: 600000 });
const cfgPath = existsSync(imgDir + "/fetcher_config.json") ? imgDir + "/fetcher_config.json" : imgDir + "/image-provenance.json";
const cfgRaw = readFileSync(cfgPath, "utf8");

const serviceListRaw = sh(["service", "list"]);
const svcLines = serviceListRaw.split(/\\r?\\n/).filter((l) => /^\\d+\\t/.test(l));
const hasSvc = (n) => new RegExp("(?:^|\\\\s)" + n.replace(/[.*+?^$\{}()|[\\]\\\\]/g, "\\\\$&") + ":\\\\s*\\\\[", "m").test(serviceListRaw);
const missingCoreServices = coreSvcs.filter((s) => !hasSvc(s));

const amsRaw = safeSh(["dumpsys", "activity", "processes"]);
const amsPersistentSystemFound = /\\*PERS\\*\\s+UID\\s+1000\\s+.*system\\/1000/.test(amsRaw);
const displayRaw = safeSh(["dumpsys", "display"]);
const audioRaw = safeSh(["dumpsys", "audio"]);
const connRaw = safeSh(["dumpsys", "connectivity"]);
const notifRaw = safeSh(["dumpsys", "notification", "--stats"]);

const sfDispRaw = safeSh(["dumpsys", "SurfaceFlinger", "--display-id"]);
const sfDisplayLine = sfDispRaw.split(/\\r?\\n/).map((l) => l.trim()).find((l) => l.includes("HWC display 0")) || "";
const wmSizeRaw = safeSh(["wm", "size"]);
const wmDensityRaw = safeSh(["wm", "density"]);
const wmSize = (wmSizeRaw.match(/(?:Override|Physical) size:\\s*(\\d+x\\d+)/i) || [])[1] || "";
const wmDensity = (wmDensityRaw.match(/(?:Override|Physical) density:\\s*(\\d+)/i) || [])[1] || "";
const sfLayers = safeSh(["dumpsys", "SurfaceFlinger", "--list"]).split(/\\r?\\n/).map((l) => l.trim()).filter(Boolean);

const inputRaw = safeSh(["dumpsys", "input"]);
const inputPaths = [...new Set([...inputRaw.matchAll(/Path:\\s*(\\/dev\\/input\\/event\\d+)/g)].map((m) => m[1]))].sort();

const pngBuf = adb(["exec-out", "screencap", "-p"], 32 * 1024 * 1024);
const magic = pngBuf.length >= 8 && pngBuf.subarray(0, 8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
const width = pngBuf.length >= 24 ? pngBuf.readUInt32BE(16) : 0;
const height = pngBuf.length >= 24 ? pngBuf.readUInt32BE(20) : 0;
const bitDepth = pngBuf.length >= 26 ? pngBuf[24] : 0;
const colorType = pngBuf.length >= 26 ? pngBuf[25] : 0;
const ihdrCrcOk = pngBuf.length >= 33 && ((zlib.crc32(pngBuf.subarray(12, 29)) >>> 0) === pngBuf.readUInt32BE(29));
const iend = pngBuf.length >= 12 && pngBuf.subarray(pngBuf.length - 8, pngBuf.length - 4).toString("ascii") === "IEND";

const pkgList = new Set(sh(["cmd", "package", "list", "packages"]).split(/\\r?\\n/).map((l) => l.trim()).filter((l) => l.startsWith("package:")).map((l) => l.slice(8)));
const lineagePackageCount = [...pkgList].filter((p) => p.startsWith("org.lineageos.")).length;

const wvRaw = safeSh(["dumpsys", "webviewupdate"]);
const curWv = wvRaw.match(/Current WebView package \\(name, version\\):\\s*\\(([^,\\s]+),\\s*([^)\\s]+)\\)/);
const webViewPackageName = curWv ? curWv[1] : "";
const webViewVersionName = curWv ? curWv[2] : "";
const webViewInstalled = /Any WebView package installed:\\s*true/i.test(wvRaw);
const webViewDirty = /WebView package dirty:\\s*true/i.test(wvRaw);
const validSection = webViewPackageName && wvRaw.includes("Valid package " + webViewPackageName);
const relroMatch = wvRaw.match(/Num Relros Finished:\\s*(\\d+)/i) || wvRaw.match(/relros[^0-9]*(\\d+)/i);
const webViewRelrosFinished = relroMatch ? Number(relroMatch[1]) : (validSection ? 1 : 0);

const mountsRaw = safeSh(["cat", "/proc/mounts"]);
const mountsReadable = mountsRaw.trim().length > 0;
const mountLines = mountsRaw.split(/\\r?\\n/);
const dataLine = mountLines.find((l) => l.split(" ")[1] === "/data") || "";
const procLine = mountLines.find((l) => l.split(" ")[1] === "/proc") || "";
const dataOpts = (dataLine.split(" ")[3] || "").split(",");
const procOpts = (procLine.split(" ")[3] || "").split(",");
const awaiFsMounts = mountLines.filter((l) => /\\b(awai[-_]?fs|wnfs)\\b/i.test(l)).length;
const awaiFsServices = svcLines.filter((l) => /\\b(awai[-_]?fs|wnfs)\\b/i.test(l)).length;

const snapshot = {
  serviceCount: svcLines.length,
  missingCoreServices,
  amsPersistentSystemFound,
  displayDumpOk: /DISPLAY MANAGER/i.test(displayRaw),
  audioDumpOk: /audio/i.test(audioRaw) && audioRaw.trim().length > 0,
  connectivityDumpOk: /Active default network:|Connectivity/i.test(connRaw),
  notificationServiceDumpOk: notifRaw.includes('"service":"Notification Manager"'),
  sfHwcDisplay0Found: sfDisplayLine.length > 0,
  sfDisplayLine,
  wmSize,
  wmDensity,
  sfLayerCount: sfLayers.length,
  sfLayerListSha256: sha(sfLayers.join("\\n")),
  inputReaderPresent: /Input Reader State/i.test(inputRaw),
  inputDispatcherPresent: /Input Dispatcher State/i.test(inputRaw),
  inputDeviceCount: inputPaths.length,
  inputDevicesSha256: sha(inputPaths.join("\\n")),
  screencap: {
    byteLength: pngBuf.length,
    magic,
    width,
    height,
    bitDepth,
    colorType,
    ihdrCrcOk,
    iend,
    sha256: createHash("sha256").update(pngBuf).digest("hex"),
  },
  lineageVersion: prop("ro.lineage.version"),
  lineageBuildVersion: prop("ro.lineage.build.version"),
  lineagePackageCount,
  webViewPackageName,
  webViewVersionName,
  webViewInstalled,
  webViewValid: Boolean(validSection),
  webViewDirty,
  webViewRelrosFinished,
  selinuxEnforce: sh(["getenforce"]).trim(),
  shellContext: identity.shellSecurityContext,
  shellUid: sh(["id", "-u"]).trim(),
  adbdRoot: identity.adbdRoot,
  dataMountNosuidNodev: dataOpts.includes("nosuid") && dataOpts.includes("nodev"),
  procHidepidInvisible: procOpts.includes("hidepid=invisible") || procOpts.includes("hidepid=2"),
  awaiHomeInstalled: pkgList.has("network.awai.home"),
  awaiStoreInstalled: pkgList.has("network.awai.store"),
  itonamiManimaniInstalled: pkgList.has("network.itonami.app"),
  launcher3Installed: pkgList.has("com.android.launcher3"),
  systemUiInstalled: pkgList.has("com.android.systemui"),
  mountsReadable,
  awaiFsMountOrServiceCount: awaiFsMounts + awaiFsServices,
};

process.stdout.write(JSON.stringify({ identity, fetchedRaw, bootedRaw, cfgRaw, snapshot }));
`;

  const stdout = execFileSync(
    "ssh",
    ["-o", "BatchMode=yes", "-o", "ConnectTimeout=30", sshHost, resolveK11RemoteNodeBin(sshHost), "-"],
    { input: remoteScript, encoding: "utf8", timeout: 180000, maxBuffer: 16 * 1024 * 1024 },
  );
  const parsed = JSON.parse(stdout) as {
    identity: WidenedTargetIdentity;
    fetchedRaw: string;
    bootedRaw: string;
    cfgRaw: string;
    snapshot: K11Snapshot;
  };
  return {
    targetIdentity: parsed.identity,
    referenceImage: parseReferenceImageProvenance(parsed.fetchedRaw, parsed.bootedRaw, parsed.cfgRaw),
    snapshot: parsed.snapshot,
  };
}

function readBaselineGateKCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, BASELINE_GATE_K_EVIDENCE_REL), "utf8");
  const parsed = JSON.parse(raw) as { receiptCid?: unknown };
  if (typeof parsed.receiptCid !== "string" || !parsed.receiptCid.startsWith("bafyrei")) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      `Missing valid receiptCid in ${BASELINE_GATE_K_EVIDENCE_REL}.`,
    );
  }
  return parsed.receiptCid;
}

function canonicalPayload(r: K11FrameworkMeijiPayload | K11FrameworkMeijiReceipt): K11FrameworkMeijiPayload {
  return {
    schema: r.schema,
    cidType: r.cidType,
    gateId: r.gateId,
    domainId: r.domainId,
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
    shared6520Touched: r.shared6520Touched,
    zeroRawScreenshotCommitted: r.zeroRawScreenshotCommitted,
    handanTocScope: r.handanTocScope,
    linearRefs: r.linearRefs,
    baselineGateKReceiptCid: r.baselineGateKReceiptCid,
    targetIdentity: r.targetIdentity,
    referenceImage: r.referenceImage,
    screencapMeta: r.screencapMeta,
    status: r.status,
    counts: r.counts,
    checks: r.checks,
    negativeSelfChecks: r.negativeSelfChecks,
    note: r.note,
  };
}

export function sealK11FrameworkMeijiPayload(
  payload: K11FrameworkMeijiPayload,
): K11FrameworkMeijiReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalPayload(payload) as unknown as DagCborValue,
  );
  return {
    receiptCid: cid,
    receiptCidType: K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };
}

export interface RunK11FrameworkMeijiOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  referenceImageDir?: string;
  identityOverride?: WidenedTargetIdentity;
  referenceImageOverride?: WidenedReferenceImage;
  snapshotOverride?: K11Snapshot;
  /** Internal flag used only by k11neg-06 to prevent recursion. */
  _skipSelfChecks?: boolean;
}

export function runK11FrameworkMeijiVerifier(
  options: RunK11FrameworkMeijiOptions = {},
): K11FrameworkMeijiReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? WIDENED_DEFAULT_SSH_HOST;
  const serial = options.serial ?? "127.0.0.1:6521";
  assertWidenedHostAndSerial(sshHost, serial);
  if (serial.trim() === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
    throw new CtsVtsWidenedDomainError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      "Gate K K11 never touches the shared 127.0.0.1:6520; use an isolated reference instance.",
    );
  }

  const negativeChecks = options._skipSelfChecks ? [] : runK11NegativeSelfChecks();
  let targetIdentity: WidenedTargetIdentity | null = null;
  let referenceImage: WidenedReferenceImage | null = null;
  let screencapMeta: K11ScreencapMeta | null = null;
  let checks: WidenedCheck[] = [];

  if (mode === "live-gad-cuttlefish") {
    let snap: K11Snapshot;
    if (options.snapshotOverride && options.identityOverride && options.referenceImageOverride) {
      targetIdentity = options.identityOverride;
      referenceImage = options.referenceImageOverride;
      snap = options.snapshotOverride;
    } else {
      if (!options.referenceImageDir) {
        throw new CtsVtsWidenedDomainError(
          "ERR_REFERENCE_IMAGE_UNRECORDED",
          "Live K11 run needs --reference-image-dir so the image hash is recorded.",
        );
      }
      const live = collectLiveBundleFromGad(sshHost, serial, options.referenceImageDir);
      targetIdentity = live.targetIdentity;
      referenceImage = live.referenceImage;
      snap = live.snapshot;
    }
    assertWidenedTargetIdentity(targetIdentity);
    screencapMeta = snap.screencap;
    checks = evaluateK11FrameworkMeijiChecks(snap);
  }

  const counts = countWidenedChecks(checks);
  const status: WidenedDomainStatus = checks.length === 0 ? "not-run" : deriveWidenedDomainStatus(counts);

  const payload: K11FrameworkMeijiPayload = {
    schema: K11_FRAMEWORK_MEIJI_RECEIPT_SCHEMA,
    cidType: K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE,
    gateId: "K",
    domainId: "K11",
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
    shared6520Touched: false,
    zeroRawScreenshotCommitted: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1051", "KOTOBA-1045", "KOTOBA-1052", "KOTOBA-296"],
    baselineGateKReceiptCid: readBaselineGateKCid(repoRoot),
    targetIdentity,
    referenceImage,
    screencapMeta,
    status,
    counts,
    checks,
    negativeSelfChecks: { allPassed: true, count: negativeChecks.length, checks: negativeChecks },
    note:
      mode === "live-gad-cuttlefish"
        ? `Gate K K11 Framework/LineageOS 24 and L9 Awai/Manimani parity on isolated Cuttlefish (${serial}, ${targetIdentity!.productDevice}, build ${referenceImage!.buildId}, unprivileged shell, verity ${targetIdentity!.verityMode}): ${status} ${counts.pass}/${counts.fail}/${counts.notRun} (pass/fail/not-run). Metadata/hashes only (zero raw screenshots committed, zero notification body text read). Absent Meiji L9 packages and Awai FS/WNFS mounts remain honestly recorded as fail. Reference-only: physicalScorePct=0, strictHardwareVerified=false, devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).`
        : `Gate K K11 dry-run: ${negativeChecks.length} fail-closed self-checks passed without contacting gad.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealK11FrameworkMeijiPayload(payload);
}

export function verifyK11FrameworkMeijiReceipt(
  receipt: K11FrameworkMeijiReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
} {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  if (
    !receipt ||
    receipt.schema !== K11_FRAMEWORK_MEIJI_RECEIPT_SCHEMA ||
    receipt.cidType !== K11_FRAMEWORK_MEIJI_RECEIPT_CID_TYPE
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      "Not a Gate K K11 Framework/Meiji receipt.",
    );
  }
  assertNoSecretMaterialInReceipt(receipt);
  if (
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.devicePassCounted !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.strictCompatBpUnchanged !== true ||
    receipt.shared6520Touched !== false ||
    receipt.zeroRawScreenshotCommitted !== true ||
    receipt.evidenceLevel !== "cuttlefish" ||
    receipt.vmKind !== "awai-vm-android"
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "K11 Framework/Meiji receipt breaks the KOTOBA-296 or metadata-only boundary.",
    );
  }
  const recomputed = computeDagCborCidV1(canonicalPayload(receipt) as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_CID_MISMATCH",
      `CID mismatch: stored ${receipt.receiptCid}, recomputed ${recomputed.cid}.`,
    );
  }
  if (receipt.baselineGateKReceiptCid !== readBaselineGateKCid(repoRoot)) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Baseline Gate K receipt CID does not match the committed K1-K4 receipt.",
    );
  }
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < K11_NEGATIVE_SELF_CHECK_COUNT) {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "K11 receipt lacks its 6 fail-closed self-checks.",
    );
  }
  if (receipt.mode === "live-gad-cuttlefish") {
    verifyK11RunCounts(receipt.checks, receipt.counts, receipt.status);
    assertWidenedTargetIdentity(receipt.targetIdentity!);
    if (receipt.targetIdentity!.serial === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
      throw new CtsVtsWidenedDomainError(
        "ERR_FORBIDDEN_ADB_SERIAL",
        "K11 was measured on shared 6520.",
      );
    }
    const ri = receipt.referenceImage;
    if (!ri || ri.systemImagesUnchangedFromFetch !== true) {
      throw new CtsVtsWidenedDomainError(
        "ERR_REFERENCE_IMAGE_UNRECORDED",
        "Live K11 lacks image provenance.",
      );
    }
    const asSums = (h: Record<string, string>): string =>
      REFERENCE_IMAGE_FILES.map((f) => `${h[f] ?? ""}  ${f}`).join("\n");
    const re = parseReferenceImageProvenance(
      asSums(ri.fetchedImageSha256),
      asSums(ri.bootedImageSha256),
      `{"build_id": "${ri.buildId}", "build_target": "${ri.buildTarget}"}`,
    );
    if (JSON.stringify(re.changedByAssembly) !== JSON.stringify(ri.changedByAssembly)) {
      throw new CtsVtsWidenedDomainError(
        "ERR_REFERENCE_IMAGE_MODIFIED",
        "changedByAssembly does not match recorded hashes.",
      );
    }
    if (!receipt.screencapMeta || !SHA256_HEX.test(receipt.screencapMeta.sha256)) {
      throw new CtsVtsWidenedDomainError(
        "ERR_RECEIPT_INVALID_SCHEMA",
        "Live K11 lacks screencap metadata hash.",
      );
    }
  } else if (receipt.checks.length > 0) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "A dry-run K11 receipt cannot hold measured checks.",
    );
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError(
      "ERR_LIVE_EXECUTION_REQUIRED",
      "Committed K11 receipt must be a live run.",
    );
  }
  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    status: receipt.status,
    counts: receipt.counts,
    checks: receipt.checks,
  };
}

export function runK11FrameworkMeijiCli(argv: string[]): unknown {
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
    const r = JSON.parse(readFileSync(resolve(v.verify), "utf8")) as K11FrameworkMeijiReceipt;
    return verifyK11FrameworkMeijiReceipt(r, { requireLiveExecution: r.mode === "live-gad-cuttlefish" });
  }
  if (v.mode !== "dry-run" && v.mode !== "live-gad-cuttlefish") {
    throw new CtsVtsWidenedDomainError("ERR_UNKNOWN_MODE", `Unsupported --mode '${String(v.mode)}'.`);
  }
  const receipt = runK11FrameworkMeijiVerifier({
    mode: v.mode,
    sshHost: String(v["ssh-host"]),
    serial: String(v.serial),
    ...(typeof v["reference-image-dir"] === "string"
      ? { referenceImageDir: v["reference-image-dir"] }
      : {}),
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
    process.stdout.write(`${JSON.stringify(runK11FrameworkMeijiCli(process.argv.slice(2)), null, 2)}\n`);
  } catch (err) {
    const code = err instanceof CtsVtsWidenedDomainError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = err instanceof CtsVtsWidenedDomainError ? 2 : 1;
  }
}
