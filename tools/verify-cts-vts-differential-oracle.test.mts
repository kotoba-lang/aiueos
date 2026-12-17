import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  ALLOWED_GAD_CUTTLEFISH_SERIAL,
  CTS_VTS_ORACLE_RECEIPT_CID_TYPE,
  CTS_VTS_ORACLE_RECEIPT_SCHEMA,
  CTS_VTS_ORACLE_SURFACE_IDS,
  CtsVtsOracleError,
  EXPECTED_CUTTLEFISH_ABI,
  EXPECTED_CUTTLEFISH_DEVICE,
  EXPECTED_CUTTLEFISH_RELEASE,
  REMOTE_SYSTEM_APK_PATH,
  assertAllowedCuttlefishAdbTarget,
  assertForbiddenTokensAbsentFromCtsVtsReceipt,
  buildSyntheticElf64WithPhdrs,
  evaluateBinderSelinuxGrantDecision,
  inspectElf64Binary,
  parseCtsVtsOracleCliArgs,
  parseK1BinderSelinuxGrantEvidence,
  parseK2BionicLinkerPtTlsEvidence,
  parseK3ZygoteArtApkEvidence,
  parseK4SurfaceFlingerWebViewGreenCrossEvidence,
  parseLinkerNamespaceConfig,
  runCtsVtsDifferentialOracleVerification,
  verifyCtsVtsDifferentialOracleReceipt,
  verifyGreenCrossRoutesEgressOff,
  type CtsVtsOracleReceiptOutput,
  type LiveCtsVtsCollectorFn,
  type LiveCtsVtsSnapshot,
} from "./verify-cts-vts-differential-oracle.mts";
import { buildSyntheticApkWithSigBlockV2V3 } from "./verify-zygote-art-dex-oracle.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const GATE_K_SCRIPT = resolve(REPO_ROOT, "tools/verify-cts-vts-differential-oracle.mts");
const COMMITTED_GATE_K_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-cts-vts-oracle-20261216.json",
);

function assertGateKError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof CtsVtsOracleError,
      `Expected CtsVtsOracleError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

function buildSyntheticLiveCollector(
  mutator?: (snap: LiveCtsVtsSnapshot) => void,
): LiveCtsVtsCollectorFn {
  return ({ sshHost, serial }) => {
    const linker64Bytes = buildSyntheticElf64WithPhdrs([
      { pType: 0x1, pFlags: 4 },
      { pType: 0x1, pFlags: 5 },
      { pType: 0x1, pFlags: 6 },
      { pType: 0x2, pFlags: 6 },
      { pType: 0x6474e552, pFlags: 4 },
      { pType: 0x6474e551, pFlags: 6 },
    ]);
    const libc64Bytes = buildSyntheticElf64WithPhdrs([
      { pType: 0x1, pFlags: 4 },
      { pType: 0x1, pFlags: 5 },
      { pType: 0x1, pFlags: 6 },
      { pType: 0x2, pFlags: 6 },
      { pType: 0x7, pFlags: 4, pMemSz: 8, pAlign: 8 },
      { pType: 0x6474e552, pFlags: 4 },
      { pType: 0x6474e551, pFlags: 6 },
    ]);

    const serviceLines = [
      "Found 120 services:",
      "0\tSurfaceFlinger: [android.ui.ISurfaceComposer]",
      "1\tactivity: [android.app.IActivityManager]",
      "2\tpackage: [android.content.pm.IPackageManager]",
      "3\twindow: [android.view.IWindowManager]",
      "4\twebviewupdate: [android.webkit.IWebViewUpdateService]",
      "5\tdisplay: [android.hardware.display.IDisplayManager]",
      "6\tinput: [android.hardware.input.IInputManager]",
      "7\tconnectivity: [android.net.IConnectivityManager]",
      "8\tandroid.system.keystore2.IKeystoreService/default: [android.system.keystore2.IKeystoreService]",
      ...Array.from({ length: 111 }, (_, i) => `${i + 9}\tsynthetic.svc.${i}: []`),
    ].join("\n");

    const snap: LiveCtsVtsSnapshot = {
      sshHost,
      serial,
      productDevice: EXPECTED_CUTTLEFISH_DEVICE,
      buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      buildFingerprint:
        "generic/aosp_cf_x86_64_only_phone/vsoc_x86_64_only:17/CP4A.261205.010/eng:userdebug/test-keys",
      cpuAbi: EXPECTED_CUTTLEFISH_ABI,
      avbVersion: "1.4",
      serviceListRaw: serviceLines,
      selinuxEnforceRaw: "Enforcing\n",
      shellIdZRaw: "u:r:shell:s0\n",
      linker64Bytes,
      libc64Bytes,
      ldConfigRaw: [
        "[system]",
        "additional.namespaces = com_android_art,com_android_runtime,sphal",
        "namespace.default.isolated = true",
        "namespace.default.visible = true",
      ].join("\n"),
      psRaw: [
        "  PID  PPID USER           NAME",
        "  414     1 system         servicemanager",
        "  612     1 root           zygote64",
        "  701     1 system         surfaceflinger",
        "  862   612 system         system_server",
        " 1235   612 webview_zygote webview_zygote",
      ].join("\n"),
      dalvikvmVersionOutput: "ART version 2.1.0 x86_64",
      systemApkBytes: buildSyntheticApkWithSigBlockV2V3({ includeV2: true, includeV3: true }),
      systemApkPath: REMOTE_SYSTEM_APK_PATH,
      sfDisplayIdRaw:
        'Display 4619827353912518656 (HWC display 0): port=0 pnpId=GGL displayName="CrosvmDisplay"\n',
      wmSizeRaw: "Physical size: 1920x1080\n",
      wmDensityRaw: "Physical density: 160\n",
      dumpsysWebViewUpdateRaw: [
        "Current WebView Update Service state",
        "  Current WebView package (name, version): (com.android.webview, 157.0.8103.78)",
        "  Number of relros finished: 1",
        "  WebView package dirty: false",
        "  Valid package com.android.webview (versionName: 157.0.8103.78) is installed/enabled",
      ].join("\n"),
      ipRouteRaw: "192.168.97.0/30 dev buried_eth0 proto kernel scope link src 192.168.97.2\n",
      ip6RouteRaw: "",
      ipRouteAllTablesRaw: "default dev dummy0 table 1002 proto static scope link\n",
      ip6RouteAllTablesRaw: "",
      connectivityDumpRaw: "Active default network: none\n",
    };

    if (mutator) mutator(snap);
    return snap;
  };
}

test("Gate K dry-run produces reproducible DAG-CBOR CIDv1 receipt offline with 16 negative self-checks", () => {
  const run1 = runCtsVtsDifferentialOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });
  const run2 = runCtsVtsDifferentialOracleVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, CTS_VTS_ORACLE_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, CTS_VTS_ORACLE_RECEIPT_CID_TYPE);
  assert.equal(run1.mode, "dry-run");
  assert.equal(run1.evidenceLevel, "cuttlefish");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.nonDestructiveReadOnly, true);
  assert.equal(run1.liveExecution.executed, false);
  assert.equal(run1.summary.subsetDomainCount, 4);
  assert.equal(run1.summary.passedDomainCount, 0);
  assert.equal(run1.negativeSelfChecks.allPassed, true);
  assert.equal(run1.negativeSelfChecks.count, 16);

  const verified = verifyCtsVtsDifferentialOracleReceipt(run1, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: false,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.physicalScorePct, 0);

  assertGateKError(
    () =>
      verifyCtsVtsDifferentialOracleReceipt(run1, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("Gate K live-gad-cuttlefish mode with liveCollectorOverride verifies K1-K4 and fails closed on regressions", () => {
  const receipt = runCtsVtsDifferentialOracleVerification({
    repoRoot: REPO_ROOT,
    mode: "live-gad-cuttlefish",
    liveCollectorOverride: buildSyntheticLiveCollector(),
  });

  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.executed, true);
  assert.equal(receipt.liveExecution.status, "live-cuttlefish-cts-vts-subset-verified");
  assert.deepEqual(receipt.liveExecution.verifiedSurfaceIds, [...CTS_VTS_ORACLE_SURFACE_IDS]);
  assert.equal(receipt.summary.passedDomainCount, 4);
  assert.equal(receipt.summary.binderServiceCount, 120);
  assert.equal(receipt.summary.selinuxEnforcing, true);
  assert.equal(receipt.summary.bionicPtTlsVerified, true);
  assert.equal(receipt.summary.linkerNamespaceIsolated, true);
  assert.equal(receipt.summary.dalvikvmArtVerified, true);
  assert.equal(receipt.summary.liveApkV2V3Verified, true);
  assert.equal(receipt.summary.webView157Healthy, true);
  assert.equal(receipt.summary.greenCrossDefaultRouteAbsent, true);

  const verified = verifyCtsVtsDifferentialOracleReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.passedDomainCount, 4);
  assert.equal(verified.verifiedSurfaceCount, 10);

  // Fail closed on SELinux Permissive
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((s) => {
          s.selinuxEnforceRaw = "Permissive\n";
        }),
      }),
    "ERR_SELINUX_NOT_ENFORCING",
  );

  // Fail closed on missing PT_TLS in libc.so
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((s) => {
          s.libc64Bytes = buildSyntheticElf64WithPhdrs([
            { pType: 0x1, pFlags: 5 },
            { pType: 0x6474e552, pFlags: 4 },
            { pType: 0x6474e551, pFlags: 6 },
          ]);
        }),
      }),
    "ERR_BIONIC_PT_TLS_MISSING",
  );

  // Fail closed on Green-Cross default egress route leak
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((s) => {
          s.ipRouteRaw = "default via 10.0.2.2 dev eth0\n";
        }),
      }),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );

  // Fail closed on a per-network default route the main table does not show
  // (the recorded 6520 shape).
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((s) => {
          s.connectivityDumpRaw =
            "Active default network: 100\n lp{{Routes: [ 0.0.0.0/0 -> 192.168.97.1 buried_eth0 mtu 1500 ]}}\n";
        }),
      }),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );

  // Fail closed on WebView < 157
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "live-gad-cuttlefish",
        liveCollectorOverride: buildSyntheticLiveCollector((s) => {
          s.dumpsysWebViewUpdateRaw = s.dumpsysWebViewUpdateRaw.replace("157.0.8103.78", "156.0.0.1");
        }),
      }),
    "ERR_WEBVIEW_VERSION_TOO_OLD",
  );

  // Post-seal tamper fails closed
  const tampered = structuredClone(receipt);
  tampered.note = "tampered note after sealing";
  assertGateKError(
    () =>
      verifyCtsVtsDifferentialOracleReceipt(tampered, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("Gate K fail-closed domain helpers reject ADB mismatch, ELF RWX, non-isolated namespace, APK v1-only, and KOTOBA-296 promotion", () => {
  assertGateKError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp",
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateKError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
        cpuAbi: "arm64-v8a",
      }),
    "ERR_CUTTLEFISH_ABI_MISMATCH",
  );
  assertGateKError(
    () =>
      evaluateBinderSelinuxGrantDecision({
        selinuxMode: "Enforcing",
        service: "package",
        capability: "kotoba.package.install",
        grantedCapabilities: [],
        callerUid: 10124,
      }),
    "ERR_KOTOBA_GRANT_DEFAULT_DENY",
  );
  assertGateKError(
    () =>
      parseK1BinderSelinuxGrantEvidence({
        serviceListRaw: "0\tSurfaceFlinger: []\n",
        selinuxEnforceRaw: "Enforcing\n",
        shellIdZRaw: "u:r:shell:s0\n",
      }),
    "ERR_BINDER_REGISTRY_INCOMPLETE",
  );
  assertGateKError(
    () =>
      inspectElf64Binary(
        buildSyntheticElf64WithPhdrs([{ pType: 0x1, pFlags: 7 }]),
        "rwx.so",
      ),
    "ERR_ELF64_WX_VIOLATION",
  );
  assertGateKError(
    () =>
      parseLinkerNamespaceConfig(
        "[system]\nadditional.namespaces = com_android_art\nnamespace.default.isolated = true\n",
      ),
    "ERR_LINKER_REQUIRED_NAMESPACE_MISSING",
  );
  assertGateKError(
    () =>
      parseK2BionicLinkerPtTlsEvidence({
        linker64Bytes: buildSyntheticElf64WithPhdrs([{ pType: 0x1, pFlags: 5 }]),
        libc64Bytes: buildSyntheticElf64WithPhdrs([{ pType: 0x1, pFlags: 5 }]),
        ldConfigRaw: "[system]\nnamespace.default.isolated = true\n",
      }),
    "ERR_ELF64_MISSING_RELRO",
  );
  assertGateKError(
    () =>
      parseK3ZygoteArtApkEvidence({
        psRaw: "612 1 root zygote64\n",
        dalvikvmVersionOutput: "ART version 2.1.0 x86_64",
        systemApkBytes: buildSyntheticApkWithSigBlockV2V3({ includeV2: true, includeV3: true }),
        systemApkPath: REMOTE_SYSTEM_APK_PATH,
      }),
    "ERR_ZYGOTE_PROCESS_TREE_INVALID",
  );
  assertGateKError(
    () =>
      verifyGreenCrossRoutesEgressOff("default via 192.168.1.1 dev wlan0\n", ""),
    "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
  );
  assertGateKError(
    () =>
      parseK4SurfaceFlingerWebViewGreenCrossEvidence({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
        cpuAbi: EXPECTED_CUTTLEFISH_ABI,
        avbVersion: "",
        sfDisplayIdRaw: 'Display 0 (HWC display 0): displayName="CrosvmDisplay"\n',
        wmSizeRaw: "Physical size: 1920x1080\n",
        wmDensityRaw: "Physical density: 160\n",
        dumpsysWebViewUpdateRaw:
          "Current WebView package (name, version): (com.android.webview, 157.0.8103.78)\nNumber of relros finished: 1\nWebView package dirty: false\nValid package com.android.webview is installed/enabled\n",
        ipRouteRaw: "",
        ip6RouteRaw: "",
      }),
    "ERR_AVB_PROPERTY_MISSING",
  );
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        requestedPhysicalScorePct: 10,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        vmKindOverride: "awai-vm-linux",
      }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateKError(
    () =>
      runCtsVtsDifferentialOracleVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        logicalSectorBytesOverride: 4096,
      }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
});

test("Gate K CLI parser & subprocess E2E reject prohibited flags and round-trip --mode dry-run", () => {
  assertGateKError(
    () => parseCtsVtsOracleCliArgs(["--serial", "adb-LXYMQR720265220-x"]),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateKError(
    () => parseCtsVtsOracleCliArgs(["--physical-score-pct", "10"]),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateKError(
    () => parseCtsVtsOracleCliArgs(["--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateKError(
    () => parseCtsVtsOracleCliArgs(["--ssh-host", "7735hs-609d34"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );
  assertGateKError(
    () => parseCtsVtsOracleCliArgs(["--unknown-flag"]),
    "ERR_UNKNOWN_FLAG",
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-gate-k-test-"));
  try {
    const outFile = join(tmpDir, "gate-k-dry.json");
    const stdout = execFileSync(
      process.execPath,
      [GATE_K_SCRIPT, "--mode", "dry-run", "--write", outFile],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(stdout) as CtsVtsOracleReceiptOutput;
    assert.equal(parsed.mode, "dry-run");
    assert.equal(parsed.physicalScorePct, 0);

    const verifyOut = execFileSync(process.execPath, [GATE_K_SCRIPT, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyOut) as { verified: boolean; receiptCid: string };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, parsed.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("committed Gate K live Cuttlefish CTS/VTS oracle receipt passes CIDv1, K1-K4, and KOTOBA-296 checks", () => {
  const raw = readFileSync(COMMITTED_GATE_K_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromCtsVtsReceipt(raw);
  const receipt = JSON.parse(raw) as CtsVtsOracleReceiptOutput;

  const verified = verifyCtsVtsDifferentialOracleReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(verified.passedDomainCount, 4);
  assert.ok(verified.binderServiceCount >= 100);
  assert.equal(verified.verifiedSurfaceCount, 10);
  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.nonDestructiveReadOnly, true);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.targetIdentity?.serial, "127.0.0.1:6520");
  assert.equal(receipt.liveExecution.targetIdentity?.productDevice, "vsoc_x86_64_only");
  assert.equal(receipt.liveExecution.targetIdentity?.buildRelease, "17");
  assert.equal(receipt.liveExecution.k1BinderSelinuxGrant?.selinuxEnforceMode, "Enforcing");
  assert.equal(receipt.liveExecution.k2BionicLinkerPtTls?.libc64.hasPtTls, true);
  assert.equal(receipt.liveExecution.k2BionicLinkerPtTls?.defaultNamespaceIsolated, true);
  assert.equal(receipt.liveExecution.k3ZygoteArtApk?.liveSystemApk.hasV2Scheme, true);
  assert.equal(receipt.liveExecution.k3ZygoteArtApk?.liveSystemApk.hasV3Scheme, true);
  assert.ok((receipt.liveExecution.k4SurfaceFlingerWebViewGreenCross?.webViewMajorVersion ?? 0) >= 157);
  assert.equal(
    receipt.liveExecution.k4SurfaceFlingerWebViewGreenCross?.greenCrossEgressOff.defaultRouteAbsent,
    true,
  );
});
