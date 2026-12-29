// Gate K / K10 Android 17 CDD platform baseline verifier (KOTOBA-1045, KOTOBA-1052).
//
// Runs strictly read-only on an isolated Awai OS / Android 17 Cuttlefish
// instance on gad (never shared 127.0.0.1:6520, never macOS). Checks core CDD
// platform invariants that K1-K9 do not yet cover: 64-bit ABI list, Treble
// flag, 7 core Mainline APEX modules (via [ -d /apex/<mod> ] because directory
// listing on /apex is denied under u:r:shell:s0), required CDD software
// features, Conscrypt + FBE crypto, software media codec XML catalog, OpenGL ES
// version, permission/appops/user/device_policy services, seccomp-bpf on forked
// Zygote children (system_server + com.android.systemui, recording zygote64
// Seccomp: 0 honestly as context), and physical StrongBox/Keymaster marked
// strictly not-run behind the KOTOBA-296 owner gate.
//
// Reference-only evidence: physicalScorePct=0, strictHardwareVerified=false,
// devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";
import { RECORDED_6520_GREEN_CROSS_SHAPE } from "./verify-cts-vts-differential-oracle.mts";
import {
  assertWidenedHostAndSerial,
  assertWidenedTargetIdentity,
  BASELINE_GATE_K_EVIDENCE_REL,
  collectReferenceImageProvenance,
  collectWidenedTargetIdentity,
  countWidenedChecks,
  CtsVtsWidenedDomainError,
  deriveWidenedDomainStatus,
  makeGadAdbTextFn,
  parseReferenceImageProvenance,
  REFERENCE_IMAGE_FILES,
  WIDENED_DEFAULT_SSH_HOST,
  type GadAdbTextFn,
  type WidenedCheck,
  type WidenedCheckCounts,
  type WidenedDomainStatus,
  type WidenedReferenceImage,
  type WidenedTargetIdentity,
} from "./verify-cts-vts-widened-domains.mts";

export const K10_CDD_RECEIPT_SCHEMA = "aiueos.7735hs-cts-vts-k10-cdd-receipt.v1" as const;
export const K10_CDD_RECEIPT_CID_TYPE = ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_K10_CDD_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json" as const;
export const K10_NEGATIVE_SELF_CHECK_COUNT = 6;
export const MIN_OPENGLES_VERSION_3_0 = 196608; // 0x00030000

export const K10_CHECK_IDS = [
  "k10-cdd-abi64-x86-64",
  "k10-cdd-treble-enabled",
  "k10-cdd-core-apex-mounted",
  "k10-cdd-required-software-features",
  "k10-cdd-conscrypt-fbe-crypto",
  "k10-cdd-media-swcodec-catalog",
  "k10-cdd-graphics-gles-version",
  "k10-cdd-permission-appops-services",
  "k10-cdd-zygote-child-seccomp-bpf",
  "k10-cdd-hardware-strongbox-keymaster",
] as const;

export const K10_CORE_APEX_MODULES = [
  "com.android.art",
  "com.android.runtime",
  "com.android.conscrypt",
  "com.android.resolv",
  "com.android.i18n",
  "com.android.tzdata",
  "com.android.os.statsd",
] as const;

export const K10_REQUIRED_CDD_FEATURES = [
  "android.software.webview",
  "android.software.verified_boot",
  "android.software.secure_lock_screen",
  "android.software.app_widgets",
  "android.software.file_based_encryption",
] as const;

export const K10_REQUIRED_SWCODEC_MIMES = [
  "video/x-vnd.on2.vp9",
  "video/av01",
  "audio/opus",
  "audio/mp4a-latm",
] as const;

export const K10_REQUIRED_SERVICES = [
  "permissionmgr",
  "appops",
  "user",
  "device_policy",
] as const;

const NOT_RUN_STRONGBOX_REASON =
  "Cuttlefish has no physical StrongBox/Keymaster hardware security chip; hardware custody verification requires the physical 7735HS behind the owner gate (KOTOBA-296).";
const NOT_RUN_SECCOMP_EACCES_REASON =
  "Unprivileged adb shell could not read /proc/<pid>/status for system_server or com.android.systemui; reading it requires privileges this read-only oracle never uses.";

export interface K10Snapshot {
  cpuAbi: string;
  cpuAbiList64: string;
  trebleEnabled: string;
  apexDirChecksRaw: string;
  featuresRaw: string;
  conscryptJarStatRaw: string;
  cryptoState: string;
  cryptoType: string;
  swcodecXmlRaw: string;
  openglesVersionRaw: string;
  serviceListRaw: string;
  zygote64StatusRaw: string;
  systemServerStatusRaw: string;
  systemUiStatusRaw: string;
}

export interface K10NegativeSelfCheck {
  checkId: string;
  expected: string;
  actual: string;
  passed: true;
}

export interface K10CddPayload {
  schema: typeof K10_CDD_RECEIPT_SCHEMA;
  cidType: typeof K10_CDD_RECEIPT_CID_TYPE;
  gateId: "K";
  domainId: "K10";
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
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  baselineGateKReceiptCid: string;
  targetIdentity: WidenedTargetIdentity | null;
  referenceImage: WidenedReferenceImage | null;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
  negativeSelfChecks: { allPassed: true; count: number; checks: K10NegativeSelfCheck[] };
  note: string;
}

export interface K10CddReceipt extends K10CddPayload {
  receiptCid: string;
  receiptCidType: typeof K10_CDD_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

// ---------------------------------------------------------------------------
// Helpers & Pure Evaluators (never throw for measured checks)
// ---------------------------------------------------------------------------

function measured(checkId: string, ok: boolean, expected: string, observed: string): WidenedCheck {
  return { checkId, result: ok ? "pass" : "fail", expected, observed, reason: null };
}

function notRun(checkId: string, expected: string, reason: string): WidenedCheck {
  return { checkId, result: "not-run", expected, observed: "not observed", reason };
}

function parseProcSeccomp(raw: string): {
  mode: number | null;
  filters: number | null;
  denied: boolean;
} {
  if (/permission denied|no such file|cannot open/i.test(raw) || raw.trim() === "") {
    return { mode: null, filters: null, denied: true };
  }
  const modeMatch = /^Seccomp:\s*(\d+)/m.exec(raw);
  const filtersMatch = /^Seccomp_filters:\s*(\d+)/m.exec(raw);
  return {
    mode: modeMatch ? Number(modeMatch[1]) : null,
    filters: filtersMatch ? Number(filtersMatch[1]) : null,
    denied: false,
  };
}

function hasServiceEntry(serviceListRaw: string, name: string): boolean {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|\\s)${escaped}:\\s*\\[`, "m").test(serviceListRaw);
}

export function evaluateK10CddChecks(s: K10Snapshot): WidenedCheck[] {
  const abi64List = s.cpuAbiList64
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  const abiOk = s.cpuAbi.trim() === "x86_64" && abi64List.includes("x86_64");

  const trebleVal = s.trebleEnabled.trim();

  const presentApex = new Set(
    s.apexDirChecksRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith("OK:"))
      .map((l) => l.slice(3)),
  );
  const missingApex = K10_CORE_APEX_MODULES.filter((m) => !presentApex.has(m));

  const featureSet = new Set(
    s.featuresRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.startsWith("feature:"))
      .map((l) => l.slice("feature:".length).split("=")[0]),
  );
  const missingFeatures = K10_REQUIRED_CDD_FEATURES.filter((f) => !featureSet.has(f));

  const conscryptPresent = s.conscryptJarStatRaw.includes("conscrypt.jar");
  const cryptoOk =
    conscryptPresent && s.cryptoState.trim() === "encrypted" && s.cryptoType.trim() === "file";

  const missingMimes = K10_REQUIRED_SWCODEC_MIMES.filter((mime) => {
    const escaped = mime.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return !new RegExp(`type="${escaped}"`).test(s.swcodecXmlRaw);
  });

  const glesInt = /^\d+$/.test(s.openglesVersionRaw.trim())
    ? Number(s.openglesVersionRaw.trim())
    : NaN;
  const glesOk = Number.isInteger(glesInt) && glesInt >= MIN_OPENGLES_VERSION_3_0;

  const missingServices = K10_REQUIRED_SERVICES.filter((svc) => !hasServiceEntry(s.serviceListRaw, svc));

  const zSec = parseProcSeccomp(s.zygote64StatusRaw);
  const ssSec = parseProcSeccomp(s.systemServerStatusRaw);
  const uiSec = parseProcSeccomp(s.systemUiStatusRaw);
  const seccompCheck: WidenedCheck =
    ssSec.denied || uiSec.denied
      ? notRun(
          "k10-cdd-zygote-child-seccomp-bpf",
          "system_server and com.android.systemui report Seccomp=2 and Seccomp_filters>=1 (zygote64 recorded as context)",
          NOT_RUN_SECCOMP_EACCES_REASON,
        )
      : measured(
          "k10-cdd-zygote-child-seccomp-bpf",
          ssSec.mode === 2 &&
            (ssSec.filters ?? 0) >= 1 &&
            uiSec.mode === 2 &&
            (uiSec.filters ?? 0) >= 1,
          "system_server and com.android.systemui report Seccomp=2 and Seccomp_filters>=1 (zygote64=0 expected by Android design)",
          `system_server(Seccomp=${String(ssSec.mode)},filters=${String(ssSec.filters)}); com.android.systemui(Seccomp=${String(uiSec.mode)},filters=${String(uiSec.filters)}); zygote64_context(Seccomp=${String(zSec.mode)},filters=${String(zSec.filters)})`,
        );

  return [
    measured(
      "k10-cdd-abi64-x86-64",
      abiOk,
      "ro.product.cpu.abi=x86_64 and ro.product.cpu.abilist64 includes x86_64",
      `abi=${s.cpuAbi.trim()}, abilist64=${s.cpuAbiList64.trim()}`,
    ),
    measured(
      "k10-cdd-treble-enabled",
      trebleVal === "true",
      "ro.treble.enabled=true",
      `ro.treble.enabled=${trebleVal || "(empty)"}`,
    ),
    measured(
      "k10-cdd-core-apex-mounted",
      missingApex.length === 0,
      `all ${K10_CORE_APEX_MODULES.length} core Mainline APEX directories present via [ -d /apex/<mod> ]`,
      missingApex.length === 0
        ? `${K10_CORE_APEX_MODULES.length}/${K10_CORE_APEX_MODULES.length} present`
        : `missing: ${missingApex.join(", ")}`,
    ),
    measured(
      "k10-cdd-required-software-features",
      missingFeatures.length === 0,
      `pm list features contains ${K10_REQUIRED_CDD_FEATURES.join(", ")}`,
      missingFeatures.length === 0
        ? `${K10_REQUIRED_CDD_FEATURES.length}/${K10_REQUIRED_CDD_FEATURES.length} present`
        : `missing: ${missingFeatures.join(", ")}`,
    ),
    measured(
      "k10-cdd-conscrypt-fbe-crypto",
      cryptoOk,
      "conscrypt.jar present, ro.crypto.state=encrypted, ro.crypto.type=file",
      `conscryptJar=${String(conscryptPresent)}, state=${s.cryptoState.trim()}, type=${s.cryptoType.trim()}`,
    ),
    measured(
      "k10-cdd-media-swcodec-catalog",
      missingMimes.length === 0,
      `media_codecs.xml declares ${K10_REQUIRED_SWCODEC_MIMES.join(", ")}`,
      missingMimes.length === 0
        ? `${K10_REQUIRED_SWCODEC_MIMES.length}/${K10_REQUIRED_SWCODEC_MIMES.length} MIME types declared`
        : `missing: ${missingMimes.join(", ")}`,
    ),
    measured(
      "k10-cdd-graphics-gles-version",
      glesOk,
      `ro.opengles.version >= ${MIN_OPENGLES_VERSION_3_0} (OpenGL ES 3.0+)`,
      `ro.opengles.version=${s.openglesVersionRaw.trim() || "(empty)"}`,
    ),
    measured(
      "k10-cdd-permission-appops-services",
      missingServices.length === 0,
      `service list contains ${K10_REQUIRED_SERVICES.join(", ")}`,
      missingServices.length === 0
        ? `${K10_REQUIRED_SERVICES.length}/${K10_REQUIRED_SERVICES.length} registered`
        : `missing: ${missingServices.join(", ")}`,
    ),
    seccompCheck,
    notRun(
      "k10-cdd-hardware-strongbox-keymaster",
      "physical StrongBox/Keymaster chip attested on 7735HS",
      NOT_RUN_STRONGBOX_REASON,
    ),
  ];
}

export function verifyK10RunCounts(
  checks: WidenedCheck[],
  counts: WidenedCheckCounts,
  status: WidenedDomainStatus,
): void {
  const actual = countWidenedChecks(checks);
  const actualStatus = deriveWidenedDomainStatus(actual);
  if (
    checks.length !== K10_CHECK_IDS.length ||
    JSON.stringify(checks.map((c) => c.checkId)) !== JSON.stringify(K10_CHECK_IDS)
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "K10 check list does not match the canonical 10 K10_CHECK_IDS.",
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
      `K10 count mismatch: stored ${counts.pass}/${counts.fail}/${counts.notRun} (${status}), recomputed ${actual.pass}/${actual.fail}/${actual.notRun} (${actualStatus}).`,
    );
  }
  for (const c of checks) {
    if (c.result === "not-run" && (!c.reason || c.reason.trim().length < 10)) {
      throw new CtsVtsWidenedDomainError(
        "ERR_WIDENED_NOT_RUN_WITHOUT_REASON",
        `K10 check '${c.checkId}' is not-run without a reason.`,
      );
    }
  }
  if (checks.find((c) => c.checkId === "k10-cdd-hardware-strongbox-keymaster")?.result !== "not-run") {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "k10-cdd-hardware-strongbox-keymaster cannot pass on Cuttlefish (KOTOBA-296).",
    );
  }
}

export function buildSyntheticK10Snapshot(): K10Snapshot {
  return {
    cpuAbi: "x86_64",
    cpuAbiList64: "x86_64,arm64-v8a",
    trebleEnabled: "true",
    apexDirChecksRaw: K10_CORE_APEX_MODULES.map((m) => `OK:${m}`).join("\n"),
    featuresRaw: K10_REQUIRED_CDD_FEATURES.map((f) => `feature:${f}`).join("\n"),
    conscryptJarStatRaw:
      "-rw-r--r-- 1 system system 595357 1970-01-01 00:00 /apex/com.android.conscrypt/javalib/conscrypt.jar",
    cryptoState: "encrypted",
    cryptoType: "file",
    swcodecXmlRaw: K10_REQUIRED_SWCODEC_MIMES.map(
      (m, i) => `<MediaCodec name="c2.android.test${i}" type="${m}" />`,
    ).join("\n"),
    openglesVersionRaw: "196609",
    serviceListRaw: K10_REQUIRED_SERVICES.map((s, i) => `${i}\t${s}: [android.os.IInterface]`).join(
      "\n",
    ),
    zygote64StatusRaw: "Name:\tmain\nSeccomp:\t0\nSeccomp_filters:\t0\n",
    systemServerStatusRaw: "Name:\tsystem_server\nSeccomp:\t2\nSeccomp_filters:\t1\n",
    systemUiStatusRaw: "Name:\tndroid.systemui\nSeccomp:\t2\nSeccomp_filters:\t1\n",
  };
}

export function runK10NegativeSelfChecks(): K10NegativeSelfCheck[] {
  const out: K10NegativeSelfCheck[] = [];

  const badAbi = buildSyntheticK10Snapshot();
  badAbi.cpuAbi = "arm64-v8a";
  badAbi.cpuAbiList64 = "arm64-v8a";
  const r1 = evaluateK10CddChecks(badAbi).find((c) => c.checkId === "k10-cdd-abi64-x86-64")?.result;
  if (r1 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Wrong ABI64 must fail.");
  }
  out.push({ checkId: "k10neg-01-wrong-abi64-fails", expected: "fail", actual: r1, passed: true });

  const badTreble = buildSyntheticK10Snapshot();
  badTreble.trebleEnabled = "false";
  const r2 = evaluateK10CddChecks(badTreble).find((c) => c.checkId === "k10-cdd-treble-enabled")?.result;
  if (r2 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Treble=false must fail.");
  }
  out.push({ checkId: "k10neg-02-treble-disabled-fails", expected: "fail", actual: r2, passed: true });

  const badApex = buildSyntheticK10Snapshot();
  badApex.apexDirChecksRaw = K10_CORE_APEX_MODULES.slice(1).map((m) => `OK:${m}`).join("\n");
  const r3 = evaluateK10CddChecks(badApex).find((c) => c.checkId === "k10-cdd-core-apex-mounted")?.result;
  if (r3 !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Missing APEX must fail.");
  }
  out.push({ checkId: "k10neg-03-missing-core-apex-fails", expected: "fail", actual: r3, passed: true });

  const badFeat = buildSyntheticK10Snapshot();
  badFeat.featuresRaw = K10_REQUIRED_CDD_FEATURES.filter((f) => f !== "android.software.webview")
    .map((f) => `feature:${f}`)
    .join("\n");
  const r4 = evaluateK10CddChecks(badFeat).find(
    (c) => c.checkId === "k10-cdd-required-software-features",
  )?.result;
  if (r4 !== "fail") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "Missing webview feature must fail.",
    );
  }
  out.push({ checkId: "k10neg-04-missing-webview-feature-fails", expected: "fail", actual: r4, passed: true });

  const goodChecks = evaluateK10CddChecks(buildSyntheticK10Snapshot());
  let inflatedCode = "";
  try {
    verifyK10RunCounts(goodChecks, { pass: 10, fail: 0, notRun: 0 }, "pass");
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
    checkId: "k10neg-05-not-run-inflated-rejected",
    expected: "ERR_WIDENED_COUNT_INFLATION",
    actual: inflatedCode,
    passed: true,
  });

  let serialCode = "";
  try {
    runK10CddPlatformVerifier({ mode: "dry-run", serial: RECORDED_6520_GREEN_CROSS_SHAPE.serial, _skipSelfChecks: true });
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
    checkId: "k10neg-06-shared-6520-refused",
    expected: "ERR_FORBIDDEN_ADB_SERIAL",
    actual: serialCode,
    passed: true,
  });

  return out;
}

export function collectK10Snapshot(run: GadAdbTextFn): K10Snapshot {
  const prop = (k: string): string => run(["shell", "getprop", k]).trim();
  const apexLines: string[] = [];
  for (const m of K10_CORE_APEX_MODULES) {
    try {
      const out = run(["shell", "ls", "-d", `/apex/${m}`]).trim();
      apexLines.push(out === `/apex/${m}` ? `OK:${m}` : `MISS:${m}`);
    } catch {
      apexLines.push(`MISS:${m}`);
    }
  }
  const readStatus = (proc: string): string => {
    try {
      const pid = run(["shell", "pidof", proc]).trim().split(/\s+/)[0] ?? "";
      if (!/^\d+$/.test(pid)) return "No such file";
      return run(["shell", "cat", `/proc/${pid}/status`]);
    } catch (err) {
      return err instanceof Error ? err.message : String(err);
    }
  };
  let conscryptJarStatRaw = "";
  try {
    conscryptJarStatRaw = run(["shell", "ls", "-la", "/apex/com.android.conscrypt/javalib/conscrypt.jar"]);
  } catch (err) {
    conscryptJarStatRaw = err instanceof Error ? err.message : String(err);
  }
  return {
    cpuAbi: prop("ro.product.cpu.abi"),
    cpuAbiList64: prop("ro.product.cpu.abilist64"),
    trebleEnabled: prop("ro.treble.enabled"),
    apexDirChecksRaw: apexLines.join("\n"),
    featuresRaw: run(["shell", "pm", "list", "features"]),
    conscryptJarStatRaw,
    cryptoState: prop("ro.crypto.state"),
    cryptoType: prop("ro.crypto.type"),
    swcodecXmlRaw: run(["shell", "cat", "/apex/com.android.media.swcodec/etc/media_codecs.xml"]),
    openglesVersionRaw: prop("ro.opengles.version"),
    serviceListRaw: run(["shell", "service", "list"]),
    zygote64StatusRaw: readStatus("zygote64"),
    systemServerStatusRaw: readStatus("system_server"),
    systemUiStatusRaw: readStatus("com.android.systemui"),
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

function canonicalPayload(r: K10CddPayload | K10CddReceipt): K10CddPayload {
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
    handanTocScope: r.handanTocScope,
    linearRefs: r.linearRefs,
    baselineGateKReceiptCid: r.baselineGateKReceiptCid,
    targetIdentity: r.targetIdentity,
    referenceImage: r.referenceImage,
    status: r.status,
    counts: r.counts,
    checks: r.checks,
    negativeSelfChecks: r.negativeSelfChecks,
    note: r.note,
  };
}

export function sealK10CddPayload(payload: K10CddPayload): K10CddReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalPayload(payload) as unknown as DagCborValue,
  );
  return {
    receiptCid: cid,
    receiptCidType: K10_CDD_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };
}

export interface RunK10CddOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  referenceImageDir?: string;
  identityOverride?: WidenedTargetIdentity;
  referenceImageOverride?: WidenedReferenceImage;
  snapshotOverride?: K10Snapshot;
  /** Internal flag used only by k10neg-06 to prevent recursion. */
  _skipSelfChecks?: boolean;
}

export function runK10CddPlatformVerifier(options: RunK10CddOptions = {}): K10CddReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? WIDENED_DEFAULT_SSH_HOST;
  const serial = options.serial ?? "127.0.0.1:6521";
  assertWidenedHostAndSerial(sshHost, serial);
  if (serial.trim() === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
    throw new CtsVtsWidenedDomainError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      "Gate K K10 never touches the shared 127.0.0.1:6520; use an isolated reference instance.",
    );
  }

  const negativeChecks = options._skipSelfChecks ? [] : runK10NegativeSelfChecks();
  let targetIdentity: WidenedTargetIdentity | null = null;
  let referenceImage: WidenedReferenceImage | null = null;
  let checks: WidenedCheck[] = [];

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
        "Live K10 run needs --reference-image-dir so the image hash is recorded.",
      );
    }
    const snap = options.snapshotOverride ?? collectK10Snapshot(makeGadAdbTextFn(sshHost, serial));
    checks = evaluateK10CddChecks(snap);
  }

  const counts = countWidenedChecks(checks);
  const status: WidenedDomainStatus = checks.length === 0 ? "not-run" : deriveWidenedDomainStatus(counts);

  const payload: K10CddPayload = {
    schema: K10_CDD_RECEIPT_SCHEMA,
    cidType: K10_CDD_RECEIPT_CID_TYPE,
    gateId: "K",
    domainId: "K10",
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
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1052", "KOTOBA-296"],
    baselineGateKReceiptCid: readBaselineGateKCid(repoRoot),
    targetIdentity,
    referenceImage,
    status,
    counts,
    checks,
    negativeSelfChecks: { allPassed: true, count: negativeChecks.length, checks: negativeChecks },
    note:
      mode === "live-gad-cuttlefish"
        ? `Gate K K10 Android 17 CDD platform baseline on isolated Cuttlefish (${serial}, ${targetIdentity!.productDevice}, build ${referenceImage!.buildId}, unprivileged shell, verity ${targetIdentity!.verityMode}): ${status} ${counts.pass}/${counts.fail}/${counts.notRun} (pass/fail/not-run). Core APEX probed via [ -d /apex/<mod> ]; seccomp-bpf checked on forked children system_server and com.android.systemui with zygote64=0 recorded as context; StrongBox/Keymaster stays not-run behind KOTOBA-296. Reference-only: physicalScorePct=0, strictHardwareVerified=false, devicePassCounted=false, requiresOwnerPhysicalGate=true.`
        : `Gate K K10 dry-run: ${negativeChecks.length} fail-closed self-checks passed without contacting gad.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealK10CddPayload(payload);
}

export function verifyK10CddReceipt(
  receipt: K10CddReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
} {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  if (!receipt || receipt.schema !== K10_CDD_RECEIPT_SCHEMA || receipt.cidType !== K10_CDD_RECEIPT_CID_TYPE) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_INVALID_SCHEMA", "Not a Gate K K10 CDD receipt.");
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
    receipt.evidenceLevel !== "cuttlefish" ||
    receipt.vmKind !== "awai-vm-android"
  ) {
    throw new CtsVtsWidenedDomainError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "K10 CDD receipt breaks the KOTOBA-296 boundary.",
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
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < K10_NEGATIVE_SELF_CHECK_COUNT) {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "K10 CDD receipt lacks its 6 fail-closed self-checks.",
    );
  }
  if (receipt.mode === "live-gad-cuttlefish") {
    verifyK10RunCounts(receipt.checks, receipt.counts, receipt.status);
    assertWidenedTargetIdentity(receipt.targetIdentity!);
    if (receipt.targetIdentity!.serial === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
      throw new CtsVtsWidenedDomainError("ERR_FORBIDDEN_ADB_SERIAL", "K10 was measured on shared 6520.");
    }
    const ri = receipt.referenceImage;
    if (!ri || ri.systemImagesUnchangedFromFetch !== true) {
      throw new CtsVtsWidenedDomainError("ERR_REFERENCE_IMAGE_UNRECORDED", "Live K10 lacks image provenance.");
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
  } else if (receipt.checks.length > 0) {
    throw new CtsVtsWidenedDomainError(
      "ERR_WIDENED_COUNT_INFLATION",
      "A dry-run K10 receipt cannot hold measured checks.",
    );
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError(
      "ERR_LIVE_EXECUTION_REQUIRED",
      "Committed K10 receipt must be a live run.",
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

export function runK10CddCli(argv: string[]): unknown {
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
    const r = JSON.parse(readFileSync(resolve(v.verify), "utf8")) as K10CddReceipt;
    return verifyK10CddReceipt(r, { requireLiveExecution: r.mode === "live-gad-cuttlefish" });
  }
  if (v.mode !== "dry-run" && v.mode !== "live-gad-cuttlefish") {
    throw new CtsVtsWidenedDomainError("ERR_UNKNOWN_MODE", `Unsupported --mode '${String(v.mode)}'.`);
  }
  const receipt = runK10CddPlatformVerifier({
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
    process.stdout.write(`${JSON.stringify(runK10CddCli(process.argv.slice(2)), null, 2)}\n`);
  } catch (err) {
    const code = err instanceof CtsVtsWidenedDomainError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = err instanceof CtsVtsWidenedDomainError ? 2 : 1;
  }
}
