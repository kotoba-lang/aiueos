// Gate K / K4 re-run with the per-network Green-Cross route check (KOTOBA-1045).
//
// The 2026-12-16 K1-K4 receipt proved Green-Cross egress-off from the main
// `ip route` table only. Android keeps each network's routes in its own policy
// table, so a per-network default route (seen on the shared 127.0.0.1:6520 as
// ConnectivityService `0.0.0.0/0 -> 192.168.97.1`) was invisible to it.
//
// This tool re-runs every K4 check with the stricter route check on an
// isolated stock Android 17 Cuttlefish on gad (never 6520, never macOS) and
// records pass / fail / not-run per check:
//   - run "as-booted": the stock image's own network configuration;
//   - run "egress-off-control": the same disposable instance after
//     `cmd connectivity airplane-mode enable`, the positive control showing the
//     check passes when no network routes off the host link.
// It also replays the recorded 6520 output (never re-read from 6520) so the
// baseline K4 verdict under the new check is reproducible offline.
//
// Reference-only evidence: physicalScorePct=0, strictHardwareVerified=false,
// devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";
import {
  evaluateGreenCrossRouteSources,
  GREEN_CROSS_ROUTE_SOURCES,
  MIN_WEBVIEW_MAJOR_VERSION,
  RECORDED_6520_GREEN_CROSS_SHAPE,
  type GreenCrossRouteSource,
} from "./verify-cts-vts-differential-oracle.mts";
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

export const K4_RERUN_RECEIPT_SCHEMA = "aiueos.7735hs-cts-vts-k4-green-cross-rerun-receipt.v1" as const;
export const K4_RERUN_RECEIPT_CID_TYPE = ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_K4_RERUN_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json" as const;
export const LEGACY_K4_RERUN_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261218.json" as const;
export const K4_RERUN_RUN_IDS = ["as-booted", "egress-off-control"] as const;
export type K4RerunRunId = (typeof K4_RERUN_RUN_IDS)[number];
export const K4_RERUN_NEGATIVE_SELF_CHECK_COUNT = 5;

export const K4_CHECK_IDS = [
  "k4-sf-hwc-display-0",
  "k4-display-size-density",
  "k4-webview-provider-current",
  "k4-webview-major-157",
  "k4-webview-provider-healthy",
  "k4-green-cross-main-table",
  "k4-green-cross-all-tables",
  "k4-green-cross-connectivity-per-network",
] as const;

const GREEN_CROSS_CHECK_ID: Record<GreenCrossRouteSource, string> = {
  "main-table": "k4-green-cross-main-table",
  "all-tables": "k4-green-cross-all-tables",
  "connectivity-per-network": "k4-green-cross-connectivity-per-network",
};

const NOT_RUN_REPLAY_REASON =
  "Not recorded on 6520 during the earlier read-only probe; 6520 is never re-read, so this check cannot run in the replay.";

export interface K4Snapshot {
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

export interface K4RunEvidence {
  runId: K4RerunRunId;
  networkConfiguration: string;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
}

export interface K4RecordedReplay {
  serial: string;
  recordedAt: string;
  source: "recorded-output-replay";
  rereadFromDevice: false;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
  baselineK4GreenCrossVerdictUnderStricterCheck: "fail";
}

export interface K4RerunNegativeSelfCheck {
  checkId: string;
  expected: string;
  actual: string;
  passed: true;
}

export interface K4RerunPayload {
  schema: typeof K4_RERUN_RECEIPT_SCHEMA;
  cidType: typeof K4_RERUN_RECEIPT_CID_TYPE;
  gateId: "K";
  domainId: "K4";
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
  baselineK4GreenCrossCounted: false;
  greenCrossRouteSources: GreenCrossRouteSource[];
  targetIdentity: WidenedTargetIdentity | null;
  referenceImage: WidenedReferenceImage | null;
  runs: K4RunEvidence[];
  recordedReplay: K4RecordedReplay;
  negativeSelfChecks: { allPassed: true; count: number; checks: K4RerunNegativeSelfCheck[] };
  note: string;
}

export interface K4RerunReceipt extends K4RerunPayload {
  receiptCid: string;
  receiptCidType: typeof K4_RERUN_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

// ---------------------------------------------------------------------------
// K4 checks (evaluate, never throw)
// ---------------------------------------------------------------------------

function measured(checkId: string, ok: boolean, expected: string, observed: string): WidenedCheck {
  return { checkId, result: ok ? "pass" : "fail", expected, observed, reason: null };
}

function notRun(checkId: string, expected: string, reason: string): WidenedCheck {
  return { checkId, result: "not-run", expected, observed: "not observed", reason };
}

function greenCrossChecks(
  ipRouteRaw: string,
  ip6RouteRaw: string,
  perNetwork: { ipRouteAllTablesRaw: string; ip6RouteAllTablesRaw: string; connectivityDumpRaw: string },
  notObserved: ReadonlySet<GreenCrossRouteSource> = new Set(),
): WidenedCheck[] {
  const findings = evaluateGreenCrossRouteSources(ipRouteRaw, ip6RouteRaw, perNetwork);
  return findings.map((f) => {
    const id = GREEN_CROSS_CHECK_ID[f.source];
    const expected = `no default route except dummy0/lo sinks or non-forwarding types (${f.source})`;
    if (notObserved.has(f.source)) return notRun(id, expected, NOT_RUN_REPLAY_REASON);
    const observed =
      f.violations.length > 0
        ? `violations: ${f.violations.join(" | ")}`
        : `${f.observedRouteCount} routes, sink defaults: ${f.allowedSinkDefaultRoutes.length}`;
    return measured(id, f.violations.length === 0, expected, observed);
  });
}

export function evaluateK4Checks(s: K4Snapshot): WidenedCheck[] {
  const hwcLine =
    s.sfDisplayIdRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.includes("HWC display 0")) ?? "";
  const size = s.wmSizeRaw.match(/(?:Override|Physical) size:\s*(\d+)x(\d+)/i);
  const density = s.wmDensityRaw.match(/(?:Override|Physical) density:\s*(\d+)/i);
  const cur = s.dumpsysWebViewUpdateRaw.match(
    /Current WebView package \(name, version\):\s*\(([^,\s]+),\s*([^)\s]+)\)/,
  );
  const pkg = cur ? cur[1].trim() : "";
  const version = cur ? cur[2].trim() : "";
  const major = Number(version.match(/^(\d+)\./)?.[1] ?? 0);
  const dirtyFalse = /WebView package dirty:\s*false/i.test(s.dumpsysWebViewUpdateRaw);
  const validInstalled = /Valid package com\.android\.webview\b[^\r\n]*installed\/enabled/i.test(
    s.dumpsysWebViewUpdateRaw,
  );
  const relros = Number(s.dumpsysWebViewUpdateRaw.match(/Number of relros finished:\s*(\d+)/i)?.[1] ?? 0);
  return [
    measured("k4-sf-hwc-display-0", hwcLine.length > 0, "SurfaceFlinger lists HWC display 0", hwcLine || "absent"),
    measured(
      "k4-display-size-density",
      size !== null && density !== null,
      "wm size and density parse",
      `${size ? `${size[1]}x${size[2]}` : "no size"} @ ${density ? density[1] : "no density"}`,
    ),
    measured("k4-webview-provider-current", pkg === "com.android.webview", "com.android.webview", pkg || "absent"),
    measured(
      "k4-webview-major-157",
      major >= MIN_WEBVIEW_MAJOR_VERSION,
      `WebView major >= ${MIN_WEBVIEW_MAJOR_VERSION}`,
      version || "absent",
    ),
    measured(
      "k4-webview-provider-healthy",
      dirtyFalse && validInstalled && relros >= 1,
      "dirty=false, valid installed/enabled, relros >= 1",
      `dirty=${!dirtyFalse}, valid=${validInstalled}, relros=${relros}`,
    ),
    ...greenCrossChecks(s.ipRouteRaw, s.ip6RouteRaw, {
      ipRouteAllTablesRaw: s.ipRouteAllTablesRaw,
      ip6RouteAllTablesRaw: s.ip6RouteAllTablesRaw,
      connectivityDumpRaw: s.connectivityDumpRaw,
    }),
  ];
}

export function buildK4Run(runId: K4RerunRunId, networkConfiguration: string, s: K4Snapshot): K4RunEvidence {
  const checks = evaluateK4Checks(s);
  const counts = countWidenedChecks(checks);
  return { runId, networkConfiguration, status: deriveWidenedDomainStatus(counts), counts, checks };
}

// Only the Green-Cross sources recorded on 6520 run in the replay: the main
// table and ConnectivityService. Everything else is not-run, never counted.
export function buildRecorded6520Replay(): K4RecordedReplay {
  const r = RECORDED_6520_GREEN_CROSS_SHAPE;
  const gc = greenCrossChecks(
    r.ipRouteRaw,
    r.ip6RouteRaw,
    { ipRouteAllTablesRaw: "", ip6RouteAllTablesRaw: "", connectivityDumpRaw: r.connectivityDumpRaw },
    new Set<GreenCrossRouteSource>(["all-tables"]),
  );
  const checks = [
    ...K4_CHECK_IDS.filter((id) => !id.startsWith("k4-green-cross-")).map((id) =>
      notRun(id, "measured in the 2026-12-16 receipt; outside this replay", NOT_RUN_REPLAY_REASON),
    ),
    ...gc,
  ];
  const counts = countWidenedChecks(checks);
  return {
    serial: r.serial,
    recordedAt: r.recordedAt,
    source: "recorded-output-replay",
    rereadFromDevice: false,
    status: deriveWidenedDomainStatus(counts),
    counts,
    checks,
    baselineK4GreenCrossVerdictUnderStricterCheck: "fail",
  };
}

export function verifyK4RunCounts(checks: readonly WidenedCheck[], counts: WidenedCheckCounts, status: string): void {
  const re = countWidenedChecks(checks);
  if (re.pass !== counts.pass || re.fail !== counts.fail || re.notRun !== counts.notRun) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "K4 re-run counts do not match its checks.");
  }
  if (deriveWidenedDomainStatus(re) !== status) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", `K4 re-run status '${status}' does not follow its counts.`);
  }
  for (const c of checks) {
    if (c.result === "not-run" && !c.reason) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_NOT_RUN_WITHOUT_REASON", `Check ${c.checkId} is not-run without a reason.`);
    }
  }
}

// ---------------------------------------------------------------------------
// Live collector (read-only adb on the isolated reference instance)
// ---------------------------------------------------------------------------

export function collectK4Snapshot(run: GadAdbTextFn): K4Snapshot {
  return {
    sfDisplayIdRaw: run(["shell", "dumpsys", "SurfaceFlinger", "--display-id"]),
    wmSizeRaw: run(["shell", "wm", "size"]),
    wmDensityRaw: run(["shell", "wm", "density"]),
    dumpsysWebViewUpdateRaw: run(["shell", "dumpsys", "webviewupdate"]),
    ipRouteRaw: run(["shell", "ip", "route"]),
    ip6RouteRaw: run(["shell", "ip", "-6", "route"]),
    ipRouteAllTablesRaw: run(["shell", "ip", "-4", "route", "show", "table", "all"]),
    ip6RouteAllTablesRaw: run(["shell", "ip", "-6", "route", "show", "table", "all"]),
    connectivityDumpRaw: run(["shell", "dumpsys", "connectivity"]),
  };
}

// Synthetic snapshot shaped like the isolated stock instance in airplane mode.
export function buildSyntheticEgressOffK4Snapshot(): K4Snapshot {
  return {
    sfDisplayIdRaw: 'Display 4619827259835644672 (HWC display 0): port=0 displayName="Crosvm"\n',
    wmSizeRaw: "Physical size: 720x1280\n",
    wmDensityRaw: "Physical density: 320\n",
    dumpsysWebViewUpdateRaw:
      "Current WebView package (name, version): (com.android.webview, 157.0.0.1)\nWebView package dirty: false\nNumber of relros finished: 1\nValid package com.android.webview (versionName: 157.0.0.1, versionCode: 1, targetSdkVersion: 37) is  installed/enabled for all users\n",
    ipRouteRaw: "",
    ip6RouteRaw: "",
    ipRouteAllTablesRaw: "default dev dummy0 table 1002 proto static scope link\n",
    ip6RouteAllTablesRaw: "default dev dummy0 table 1002 proto static metric 1024 pref medium\n",
    connectivityDumpRaw: "Active default network: none\n",
  };
}

// ---------------------------------------------------------------------------
// Negative self-checks
// ---------------------------------------------------------------------------

function expectGreenCrossFail(
  checkId: string,
  target: string,
  mutate: (s: K4Snapshot) => void,
): K4RerunNegativeSelfCheck {
  const snap = buildSyntheticEgressOffK4Snapshot();
  const before = evaluateK4Checks(snap).find((c) => c.checkId === target)?.result;
  mutate(snap);
  const after = evaluateK4Checks(snap).find((c) => c.checkId === target)?.result;
  if (before !== "pass" || after !== "fail") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      `Self-check ${checkId} expected ${target} pass->fail, got ${String(before)}->${String(after)}.`,
    );
  }
  return { checkId, expected: `${target} fail`, actual: `${target} fail`, passed: true };
}

export function runK4RerunNegativeSelfChecks(): K4RerunNegativeSelfCheck[] {
  const replay = buildRecorded6520Replay();
  const perNet = replay.checks.find((c) => c.checkId === "k4-green-cross-connectivity-per-network");
  if (perNet?.result !== "fail" || replay.status !== "fail") {
    throw new CtsVtsWidenedDomainError(
      "ERR_NEGATIVE_SELF_CHECK_FAILED",
      "Recorded 6520 shape must fail the per-network Green-Cross check.",
    );
  }
  return [
    {
      checkId: "k4neg-01-recorded-6520-per-network-default-route",
      expected: "k4-green-cross-connectivity-per-network fail",
      actual: `k4-green-cross-connectivity-per-network ${perNet.result}`,
      passed: true,
    },
    expectGreenCrossFail("k4neg-02-policy-table-default-via-gateway", "k4-green-cross-all-tables", (s) => {
      s.ipRouteAllTablesRaw += "default via 192.168.97.5 dev buried_eth0 table 1015 proto static mtu 1500\n";
    }),
    expectGreenCrossFail("k4neg-03-ipv6-default-via-router", "k4-green-cross-all-tables", (s) => {
      s.ip6RouteAllTablesRaw += "default via fe80::1 dev wlan0 table 1016 proto ra metric 1024\n";
    }),
    expectGreenCrossFail("k4neg-04-split-default-vpn-routes", "k4-green-cross-all-tables", (s) => {
      s.ipRouteAllTablesRaw += "0.0.0.0/1 dev tun0 table 1020 proto static scope link\n";
    }),
    expectGreenCrossFail("k4neg-05-active-default-network", "k4-green-cross-connectivity-per-network", (s) => {
      s.connectivityDumpRaw = "Active default network: 100\n";
    }),
  ];
}

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

function readBaselineGateKCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, BASELINE_GATE_K_EVIDENCE_REL), "utf8");
  const cid = (JSON.parse(raw) as { receiptCid?: unknown }).receiptCid;
  if (typeof cid !== "string" || !/^bafyrei[a-z2-7]{52}$/.test(cid)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "Baseline Gate K receipt CID missing.");
  }
  return cid;
}

function canonicalPayload(r: K4RerunPayload): K4RerunPayload {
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
    baselineK4GreenCrossCounted: r.baselineK4GreenCrossCounted,
    greenCrossRouteSources: r.greenCrossRouteSources,
    targetIdentity: r.targetIdentity,
    referenceImage: r.referenceImage,
    runs: r.runs,
    recordedReplay: r.recordedReplay,
    negativeSelfChecks: r.negativeSelfChecks,
    note: r.note,
  };
}

export function sealK4RerunPayload(payload: K4RerunPayload): K4RerunReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalPayload(payload) as unknown as DagCborValue,
  );
  return {
    receiptCid: cid,
    receiptCidType: K4_RERUN_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };
}

export const RUN_NETWORK_CONFIGURATION: Record<K4RerunRunId, string> = {
  "as-booted": "image network state as booted (no runtime network toggle before measurement)",
  "egress-off-control":
    "same disposable instance after `cmd connectivity airplane-mode enable` (runtime setting only; no image, partition or root change)",
};

export interface RunK4RerunOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-gad-cuttlefish";
  sshHost?: string;
  serial?: string;
  referenceImageDir?: string;
  identityOverride?: WidenedTargetIdentity;
  referenceImageOverride?: WidenedReferenceImage;
  snapshotsOverride?: Record<K4RerunRunId, K4Snapshot>;
}

function setAirplaneMode(run: GadAdbTextFn, enabled: boolean): void {
  run(["shell", "cmd", "connectivity", "airplane-mode", enabled ? "enable" : "disable"]);
}

function waitForAirplaneMode(run: GadAdbTextFn, enabled: boolean): void {
  const want = enabled ? "enabled" : "disabled";
  for (let i = 0; i < 30; i++) {
    const got = run(["shell", "cmd", "connectivity", "airplane-mode"]).trim();
    const routes = run(["shell", "dumpsys", "connectivity"]);
    const active = routes.match(/Active default network:\s*(\S+)/)?.[1] ?? "";
    if (got === want && (enabled ? active === "none" : active !== "none" && active !== "")) return;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
  }
  throw new CtsVtsWidenedDomainError(
    "ERR_K4_NETWORK_STATE_UNSETTLED",
    `Airplane mode did not settle to '${want}' on the reference instance.`,
  );
}

export function runK4GreenCrossRerun(options: RunK4RerunOptions = {}): K4RerunReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const sshHost = options.sshHost ?? WIDENED_DEFAULT_SSH_HOST;
  const serial = options.serial ?? "127.0.0.1:6521";
  assertWidenedHostAndSerial(sshHost, serial);
  // The shared 6520 instance is never measured or toggled by this tool.
  if (serial.trim() === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
    throw new CtsVtsWidenedDomainError(
      "ERR_FORBIDDEN_ADB_SERIAL",
      "The K4 re-run never touches the shared 127.0.0.1:6520; use an isolated reference instance.",
    );
  }
  const negativeChecks = runK4RerunNegativeSelfChecks();
  const recordedReplay = buildRecorded6520Replay();

  let targetIdentity: WidenedTargetIdentity | null = null;
  let referenceImage: WidenedReferenceImage | null = null;
  const runs: K4RunEvidence[] = [];

  if (mode === "live-gad-cuttlefish") {
    targetIdentity = options.identityOverride ?? collectWidenedTargetIdentity(sshHost, serial);
    assertWidenedTargetIdentity(targetIdentity);
    referenceImage =
      options.referenceImageOverride ??
      (options.referenceImageDir ? collectReferenceImageProvenance(sshHost, options.referenceImageDir) : null);
    if (!referenceImage) {
      throw new CtsVtsWidenedDomainError(
        "ERR_REFERENCE_IMAGE_UNRECORDED",
        "Live K4 re-run needs --reference-image-dir so the stock image hash is recorded.",
      );
    }
    const adb = makeGadAdbTextFn(sshHost, serial);
    for (const runId of K4_RERUN_RUN_IDS) {
      let snap = options.snapshotsOverride?.[runId];
      if (!snap) {
        if (runId === "egress-off-control") {
          setAirplaneMode(adb, true);
          waitForAirplaneMode(adb, true);
        }
        snap = collectK4Snapshot(adb);
      }
      runs.push(buildK4Run(runId, RUN_NETWORK_CONFIGURATION[runId], snap));
    }
  }

  const summary = runs
    .map((r) => `${r.runId} ${r.status} ${r.counts.pass}/${r.counts.fail}/${r.counts.notRun}`)
    .join(", ");
  const payload: K4RerunPayload = {
    schema: K4_RERUN_RECEIPT_SCHEMA,
    cidType: K4_RERUN_RECEIPT_CID_TYPE,
    gateId: "K",
    domainId: "K4",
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
    baselineK4GreenCrossCounted: false,
    greenCrossRouteSources: [...GREEN_CROSS_ROUTE_SOURCES],
    targetIdentity,
    referenceImage,
    runs,
    recordedReplay,
    negativeSelfChecks: { allPassed: true, count: negativeChecks.length, checks: negativeChecks },
    note:
      mode === "live-gad-cuttlefish"
        ? `Gate K K4 re-run with the per-network Green-Cross check on an isolated stock Android 17 Cuttlefish (${serial}, build ${referenceImage!.buildId}, unprivileged shell, verity ${targetIdentity!.verityMode}): ${summary} (pass/fail/not-run). Recorded 6520 replay: ${recordedReplay.status} ${recordedReplay.counts.pass}/${recordedReplay.counts.fail}/${recordedReplay.counts.notRun}, so the 2026-12-16 K4 Green-Cross pass no longer counts. Reference-only: physicalScorePct=0, strictHardwareVerified=false, devicePassCounted=false, requiresOwnerPhysicalGate=true (KOTOBA-296).`
        : `Gate K K4 re-run dry-run: ${negativeChecks.length} fail-closed self-checks passed and the recorded 6520 replay fails the per-network Green-Cross check, without contacting gad.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealK4RerunPayload(payload);
}

export function verifyK4GreenCrossRerunReceipt(
  receipt: K4RerunReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): { verified: true; receiptCid: string; runs: K4RunEvidence[]; recordedReplay: K4RecordedReplay } {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  if (!receipt || receipt.schema !== K4_RERUN_RECEIPT_SCHEMA || receipt.cidType !== K4_RERUN_RECEIPT_CID_TYPE) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_INVALID_SCHEMA", "Not a Gate K K4 re-run receipt.");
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
    throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", "K4 re-run receipt breaks the KOTOBA-296 boundary.");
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
  if (receipt.baselineK4GreenCrossCounted !== false) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "The baseline K4 Green-Cross pass must not count.");
  }
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < K4_RERUN_NEGATIVE_SELF_CHECK_COUNT) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "K4 re-run receipt lacks its fail-closed self-checks.");
  }
  // The replay is deterministic: it must equal a fresh replay of the fixture.
  if (JSON.stringify(receipt.recordedReplay) !== JSON.stringify(buildRecorded6520Replay())) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Recorded 6520 replay does not match the recorded fixture.");
  }
  for (const r of receipt.runs) verifyK4RunCounts(r.checks, r.counts, r.status);
  const live = receipt.mode === "live-gad-cuttlefish";
  if (live) {
    if (JSON.stringify(receipt.runs.map((r) => r.runId)) !== JSON.stringify(K4_RERUN_RUN_IDS)) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Live K4 re-run must hold the as-booted and egress-off-control runs.");
    }
    assertWidenedTargetIdentity(receipt.targetIdentity!);
    if (receipt.targetIdentity!.serial === RECORDED_6520_GREEN_CROSS_SHAPE.serial) {
      throw new CtsVtsWidenedDomainError("ERR_FORBIDDEN_ADB_SERIAL", "K4 re-run was measured on the shared 6520.");
    }
    const ri = receipt.referenceImage;
    if (!ri || ri.systemImagesUnchangedFromFetch !== true) {
      throw new CtsVtsWidenedDomainError("ERR_REFERENCE_IMAGE_UNRECORDED", "Live K4 re-run lacks the stock image record.");
    }
    const asSums = (h: Record<string, string>): string =>
      REFERENCE_IMAGE_FILES.map((f) => `${h[f] ?? ""}  ${f}`).join("\n");
    const re = parseReferenceImageProvenance(asSums(ri.fetchedImageSha256), asSums(ri.bootedImageSha256), `{"build_id": "${ri.buildId}"}`);
    if (JSON.stringify(re.changedByAssembly) !== JSON.stringify(ri.changedByAssembly)) {
      throw new CtsVtsWidenedDomainError("ERR_REFERENCE_IMAGE_MODIFIED", "changedByAssembly does not match the recorded hashes.");
    }
  } else if (receipt.runs.length > 0) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "A dry-run K4 re-run receipt cannot hold measured runs.");
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Committed K4 re-run receipt must be a live run.");
  }
  return { verified: true, receiptCid: receipt.receiptCid, runs: receipt.runs, recordedReplay: receipt.recordedReplay };
}

export function runK4GreenCrossRerunCli(argv: string[]): unknown {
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
    const r = JSON.parse(readFileSync(resolve(v.verify), "utf8")) as K4RerunReceipt;
    return verifyK4GreenCrossRerunReceipt(r, { requireLiveExecution: r.mode === "live-gad-cuttlefish" });
  }
  if (v.mode !== "dry-run" && v.mode !== "live-gad-cuttlefish") {
    throw new CtsVtsWidenedDomainError("ERR_UNKNOWN_MODE", `Unsupported --mode '${String(v.mode)}'.`);
  }
  const receipt = runK4GreenCrossRerun({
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
    process.stdout.write(`${JSON.stringify(runK4GreenCrossRerunCli(process.argv.slice(2)), null, 2)}\n`);
  } catch (err) {
    const code = err instanceof CtsVtsWidenedDomainError ? err.code : "ERR_UNEXPECTED";
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: msg })}\n`);
    process.exitCode = err instanceof CtsVtsWidenedDomainError ? 2 : 1;
  }
}
