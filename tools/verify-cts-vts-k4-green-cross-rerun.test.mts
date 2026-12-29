import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";

import {
  evaluateGreenCrossRouteSources,
  greenCrossEvidenceCoversAllRouteSources,
  parseConnectivityLinkPropertiesRoutes,
  RECORDED_6520_GREEN_CROSS_SHAPE,
  verifyCtsVtsDifferentialOracleReceipt,
  verifyGreenCrossRoutesEgressOff,
  type CtsVtsOracleReceiptOutput,
} from "./verify-cts-vts-differential-oracle.mts";
import {
  buildK4Run,
  buildRecorded6520Replay,
  buildSyntheticEgressOffK4Snapshot,
  DEFAULT_K4_RERUN_EVIDENCE_REL,
  LEGACY_K4_RERUN_EVIDENCE_REL,
  evaluateK4Checks,
  runK4GreenCrossRerun,
  runK4RerunNegativeSelfChecks,
  sealK4RerunPayload,
  verifyK4GreenCrossRerunReceipt,
  type K4RerunReceipt,
} from "./verify-cts-vts-k4-green-cross-rerun.mts";
import { CtsVtsWidenedDomainError } from "./verify-cts-vts-widened-domains.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");

// Shapes measured on the isolated stock instance (127.0.0.1:6521, build 17174557).
const STOCK_ALL_TABLES =
  "192.168.97.4/30 dev buried_eth0 table 1000000015 proto static scope link\n" +
  "default dev dummy0 table 1002 proto static scope link\n" +
  "default via 192.168.97.5 dev buried_eth0 table 1015 proto static mtu 1500\n" +
  "192.168.97.4/30 dev buried_eth0 table 1015 proto static scope link\n" +
  "local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1\n";
const STOCK_MAIN = "192.168.97.4/30 dev buried_eth0 proto kernel scope link src 192.168.97.6\n";
const EGRESS_OFF_ALL_TABLES =
  "default dev dummy0 table 1002 proto static scope link\n" +
  "fe80::/64 dev eth1 table 1016 proto kernel metric 256 pref medium\n";

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    return (err as { code?: string }).code ?? "no-code";
  }
  return "no-error";
}

test("recorded 6520 shape passes the main table but fails the per-network check", () => {
  const r = RECORDED_6520_GREEN_CROSS_SHAPE;
  const findings = evaluateGreenCrossRouteSources(r.ipRouteRaw, r.ip6RouteRaw, {
    ipRouteAllTablesRaw: r.ipRouteRaw,
    ip6RouteAllTablesRaw: "",
    connectivityDumpRaw: r.connectivityDumpRaw,
  });
  assert.deepEqual(findings[0].violations, []);
  assert.deepEqual(findings[2].violations, [
    "0.0.0.0/0 -> 192.168.97.1 buried_eth0 mtu 1500",
    "Active default network: 100",
  ]);
  assert.equal(
    codeOf(() =>
      verifyGreenCrossRoutesEgressOff(r.ipRouteRaw, r.ip6RouteRaw, {
        ipRouteAllTablesRaw: r.ipRouteRaw,
        ip6RouteAllTablesRaw: "",
        connectivityDumpRaw: r.connectivityDumpRaw,
      }),
    ),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );
});

test("main-table-only verdict is refused instead of passed", () => {
  assert.equal(
    codeOf(() => verifyGreenCrossRoutesEgressOff(STOCK_MAIN, "")),
    "ERR_GREEN_CROSS_ROUTE_SOURCE_UNOBSERVED",
  );
});

test("stock policy-table default route fails; egress-off control with dummy0 sink passes", () => {
  assert.equal(
    codeOf(() =>
      verifyGreenCrossRoutesEgressOff(STOCK_MAIN, "", {
        ipRouteAllTablesRaw: STOCK_ALL_TABLES,
        ip6RouteAllTablesRaw: "",
        connectivityDumpRaw: "Active default network: none\n",
      }),
    ),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );
  const ok = verifyGreenCrossRoutesEgressOff("", "", {
    ipRouteAllTablesRaw: EGRESS_OFF_ALL_TABLES,
    ip6RouteAllTablesRaw: "default dev dummy0 table 1002 proto static metric 1024 pref medium\n",
    connectivityDumpRaw: "Active default network: none\n",
  });
  assert.deepEqual(ok.routeSourcesObserved, ["main-table", "all-tables", "connectivity-per-network"]);
  assert.equal(ok.allowedSinkDefaultRoutes.length, 2);
});

test("split defaults, IPv6 router defaults and non-host gateways fail; unreachable defaults pass", () => {
  const base = { ip6RouteAllTablesRaw: "", connectivityDumpRaw: "Active default network: none\n" };
  for (const line of [
    "0.0.0.0/1 dev tun0 table 1020 proto static scope link",
    "128.0.0.0/1 via 10.0.0.1 dev tun0 table 1020",
    "10.1.0.0/16 via 10.0.0.1 dev eth1 table 1016",
  ]) {
    assert.equal(
      codeOf(() => verifyGreenCrossRoutesEgressOff("", "", { ...base, ipRouteAllTablesRaw: `${line}\n` })),
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      line,
    );
  }
  assert.equal(
    codeOf(() =>
      verifyGreenCrossRoutesEgressOff("", "", {
        ...base,
        ipRouteAllTablesRaw: "local 127.0.0.1 dev lo table local\n",
        ip6RouteAllTablesRaw: "default via fe80::1 dev wlan0 table 1016 proto ra metric 1024\n",
      }),
    ),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );
  const ok = verifyGreenCrossRoutesEgressOff("", "", {
    ...base,
    ipRouteAllTablesRaw: "unreachable default table 1050 proto static\n",
  });
  assert.equal(ok.defaultRouteAbsent, true);
});

test("ConnectivityService LinkProperties routes are parsed per entry", () => {
  assert.deepEqual(parseConnectivityLinkPropertiesRoutes(RECORDED_6520_GREEN_CROSS_SHAPE.connectivityDumpRaw), [
    "0.0.0.0/0 -> 192.168.97.1 buried_eth0 mtu 1500",
    "192.168.97.0/30 -> 0.0.0.0 buried_eth0 mtu 0",
  ]);
});

test("baseline K1-K4 receipt still verifies but its Green-Cross surface no longer counts", () => {
  const raw = readFileSync(resolve(REPO_ROOT, "docs/evidence/7735hs-cts-vts-oracle-20261216.json"), "utf8");
  const v = verifyCtsVtsDifferentialOracleReceipt(JSON.parse(raw) as CtsVtsOracleReceiptOutput, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(v.greenCrossAllRouteSourcesObserved, false);
  assert.equal(v.verifiedSurfaceCount, 10);
  assert.equal(v.countedSurfaceIds.length, 9);
  assert.ok(!v.countedSurfaceIds.includes("L4.3-green-cross-default-egress-off"));
  assert.equal(greenCrossEvidenceCoversAllRouteSources({ routeSourcesObserved: ["main-table"] }), false);
});

test("K4 checks on the synthetic egress-off snapshot all pass; WebView 149 fails only its floor", () => {
  const snap = buildSyntheticEgressOffK4Snapshot();
  assert.ok(evaluateK4Checks(snap).every((c) => c.result === "pass"));
  snap.dumpsysWebViewUpdateRaw = snap.dumpsysWebViewUpdateRaw.replaceAll("157.0.0.1", "149.0.7827.5");
  const run = buildK4Run("egress-off-control", "test", snap);
  assert.deepEqual(run.counts, { pass: 7, fail: 1, notRun: 0 });
  assert.equal(run.status, "fail");
  assert.equal(run.checks.find((c) => c.result === "fail")?.checkId, "k4-webview-major-157");
});

test("recorded 6520 replay counts only recorded sources and fails", () => {
  const replay = buildRecorded6520Replay();
  assert.equal(replay.rereadFromDevice, false);
  assert.deepEqual(replay.counts, { pass: 1, fail: 1, notRun: 6 });
  assert.equal(replay.status, "fail");
  assert.ok(replay.checks.filter((c) => c.result === "not-run").every((c) => c.reason));
  assert.equal(runK4RerunNegativeSelfChecks().length, 5);
});

test("K4 re-run refuses the shared 6520 and physical serials", () => {
  for (const serial of ["127.0.0.1:6520", "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp"]) {
    assert.throws(
      () => runK4GreenCrossRerun({ repoRoot: REPO_ROOT, serial }),
      (e: unknown) => e instanceof CtsVtsWidenedDomainError && e.code === "ERR_FORBIDDEN_ADB_SERIAL",
    );
  }
});

test("dry-run K4 re-run is reproducible and holds no measured runs", () => {
  const a = runK4GreenCrossRerun({ repoRoot: REPO_ROOT });
  const b = runK4GreenCrossRerun({ repoRoot: REPO_ROOT });
  assert.equal(a.receiptCid, b.receiptCid);
  assert.equal(a.runs.length, 0);
  verifyK4GreenCrossRerunReceipt(a, { repoRoot: REPO_ROOT });
  assert.throws(
    () => verifyK4GreenCrossRerunReceipt(a, { repoRoot: REPO_ROOT, requireLiveExecution: true }),
    (e: unknown) => (e as { code?: string }).code === "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("committed K4 re-run receipt (Awai OS RC147) verifies 8/0/0 as-booted and egress-off-control; legacy 2026-12-18 stays valid", () => {
  const r = JSON.parse(readFileSync(resolve(REPO_ROOT, DEFAULT_K4_RERUN_EVIDENCE_REL), "utf8")) as K4RerunReceipt;
  const v = verifyK4GreenCrossRerunReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.equal(r.targetIdentity?.serial, "127.0.0.1:6521");
  assert.equal(r.targetIdentity?.productDevice, "vsoc_x86_64");
  assert.equal(r.targetIdentity?.shellSecurityContext, "u:r:shell:s0");
  assert.equal(r.targetIdentity?.adbdRoot, false);
  assert.equal(r.referenceImage?.buildId, "1797949180");
  assert.deepEqual(
    v.runs.map((x) => [x.runId, x.status, x.counts.pass, x.counts.fail, x.counts.notRun]),
    [
      ["as-booted", "pass", 8, 0, 0],
      ["egress-off-control", "pass", 8, 0, 0],
    ],
  );
  assert.equal(v.runs[0].checks.find((c) => c.checkId === "k4-webview-major-157")?.observed, "157.0.8103.78");
  assert.equal(v.recordedReplay.status, "fail");
  assert.deepEqual(v.recordedReplay.counts, { pass: 1, fail: 1, notRun: 6 });
  assert.equal(r.physicalScorePct, 0);
  assert.equal(r.devicePassCounted, false);
  assert.equal(r.shared6520Touched, false);

  const legacy = JSON.parse(readFileSync(resolve(REPO_ROOT, LEGACY_K4_RERUN_EVIDENCE_REL), "utf8")) as K4RerunReceipt;
  const lv = verifyK4GreenCrossRerunReceipt(legacy, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.equal(legacy.referenceImage?.buildId, "17174557");
  assert.deepEqual(
    lv.runs.map((x) => [x.runId, x.status, x.counts.pass, x.counts.fail, x.counts.notRun]),
    [
      ["as-booted", "fail", 5, 3, 0],
      ["egress-off-control", "fail", 7, 1, 0],
    ],
  );
  const ctl = lv.runs[1].checks.filter((c) => c.checkId.startsWith("k4-green-cross-"));
  assert.ok(ctl.every((c) => c.result === "pass"));
});

test("K4 re-run verifier rejects inflated counts and a counted baseline", () => {
  const r = JSON.parse(readFileSync(resolve(REPO_ROOT, DEFAULT_K4_RERUN_EVIDENCE_REL), "utf8")) as K4RerunReceipt;
  const inflated = structuredClone(r);
  inflated.runs[0].counts = { pass: 9, fail: 0, notRun: 0 };
  const { receiptCid: _c, receiptCidType: _t, dagCborSha256: _s, dagCborByteLength: _l, ...payload } = inflated;
  assert.throws(
    () => verifyK4GreenCrossRerunReceipt(sealK4RerunPayload(payload), { repoRoot: REPO_ROOT }),
    (e: unknown) => (e as { code?: string }).code === "ERR_WIDENED_COUNT_INFLATION",
  );
  const legacyInflated = JSON.parse(readFileSync(resolve(REPO_ROOT, LEGACY_K4_RERUN_EVIDENCE_REL), "utf8")) as K4RerunReceipt;
  legacyInflated.runs[0].counts = { pass: 8, fail: 0, notRun: 0 };
  const { receiptCid: _lc, receiptCidType: _lt, dagCborSha256: _ls, dagCborByteLength: _ll, ...legacyPayload } = legacyInflated;
  assert.throws(
    () => verifyK4GreenCrossRerunReceipt(sealK4RerunPayload(legacyPayload), { repoRoot: REPO_ROOT }),
    (e: unknown) => (e as { code?: string }).code === "ERR_WIDENED_COUNT_INFLATION",
  );
  const counted = structuredClone(payload) as typeof payload & { baselineK4GreenCrossCounted: boolean };
  (counted as { baselineK4GreenCrossCounted: boolean }).baselineK4GreenCrossCounted = true;
  assert.throws(
    () => verifyK4GreenCrossRerunReceipt(sealK4RerunPayload(counted as typeof payload), { repoRoot: REPO_ROOT }),
    (e: unknown) => (e as { code?: string }).code === "ERR_WIDENED_COUNT_INFLATION",
  );
});
