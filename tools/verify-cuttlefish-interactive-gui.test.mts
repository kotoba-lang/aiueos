import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  ALLOWED_GAD_CUTTLEFISH_SERIAL,
  CUTTLEFISH_GUI_RECEIPT_CID_TYPE,
  CUTTLEFISH_GUI_RECEIPT_SCHEMA,
  CuttlefishGuiVerifierError,
  EXPECTED_CUTTLEFISH_DEVICE,
  EXPECTED_CUTTLEFISH_RELEASE,
  assertAllowedCuttlefishAdbTarget,
  assertForbiddenTokensAbsentFromReceipt,
  buildSyntheticRgbaPng,
  parseAndValidatePngScreencap,
  parseCuttlefishGuiCliArgs,
  parseL72SurfaceFlingerEvidence,
  parseL91SystemUiLauncherEvidence,
  parseL94WebView157Evidence,
  runCuttlefishInteractiveGuiVerification,
  verifyCuttlefishInteractiveGuiReceipt,
  type CuttlefishGuiReceiptOutput,
  type LiveCuttlefishSnapshot,
} from "./verify-cuttlefish-interactive-gui.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const GATE_H_SCRIPT = resolve(REPO_ROOT, "tools/verify-cuttlefish-interactive-gui.mts");
const COMMITTED_GATE_H_EVIDENCE = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-cuttlefish-gui-live-20261215.json",
);

function assertGateHError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof CuttlefishGuiVerifierError,
      `Expected CuttlefishGuiVerifierError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

function buildSyntheticLiveSnapshot(): LiveCuttlefishSnapshot {
  const richPng = buildSyntheticRgbaPng(128, 72, (x, y) => [
    (x * 7 + y * 3) & 0xff,
    (x * 13 ^ (y * 17)) & 0xff,
    ((x + y) * 29) & 0xff,
    255,
  ]);
  return {
    sshHost: "gad",
    serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
    productDevice: EXPECTED_CUTTLEFISH_DEVICE,
    buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
    buildFingerprint:
      "generic/aosp_cf_x86_64_only_phone/vsoc_x86_64_only:17/CP4A.261205.010/eng:userdebug/test-keys",
    sfListRaw: [
      "RequestedLayerState{5427265 StatusBar#70 parentId=513}",
      "RequestedLayerState{194faf5 NotificationShade#68 parentId=67}",
      'RequestedLayerState{Display 0 name="Built-in Screen"#29}',
      "RequestedLayerState{Input Overlays#32 parentId=29}",
      "RequestedLayerState{ImeContainer#12 parentId=498}",
      "RequestedLayerState{ActivityRecord{com.android.launcher3/.QuickstepLauncher}#73}",
    ].join("\n"),
    sfDisplayIdRaw:
      'Display 4619827353912518656 (HWC display 0): port=0 pnpId=GGL screenPartStatus=UNSUPPORTED displayName="CrosvmDisplay"',
    wmSizeRaw: "Physical size: 128x72",
    wmDensityRaw: "Physical density: 160",
    dumpsysDisplayRaw:
      'DisplayDeviceInfo{"Built-in Screen": 128 x 72, renderFrameRate 60.000004, state ON, committedState ON}',
    windowDisplaysRaw: [
      "WINDOW MANAGER DISPLAY CONTENTS (dumpsys window displays)",
      "  Display: mDisplayId=0 (organized)",
      "    init=128x72 160dpi cur=128x72",
      "  mSleeping=false mAllSleepTokens=[]",
      "  mImeWindow=Window{479f6f9 u0 InputMethod}",
      "  mCurrentFocus=Window{2b265ee u0 org.chromium.webview_shell/org.chromium.webview_shell.WebViewBrowserActivity}",
      "  mFocusedApp=ActivityRecord{153703057 u0 org.chromium.webview_shell/.WebViewBrowserActivity t26}",
    ].join("\n"),
    psRaw: [
      "system 701 1 0 0 0 0 S surfaceflinger",
      "u0_a89 1132 612 0 0 0 0 S com.android.systemui",
      "u0_a84 1482 612 0 0 0 0 S com.android.launcher3",
      "u0_a124 2361 612 0 0 0 0 S network.awai.home",
      "u0_a68 5460 612 0 0 0 0 S org.chromium.webview_shell",
      "u0_i9014 5491 1235 0 0 0 0 S org.chromium.webview_shell:com.android.webview:sandboxed_process0",
    ].join("\n"),
    pmPackagesRaw: [
      "package:com.android.systemui",
      "package:network.awai.home",
      "package:com.android.launcher3",
      "package:com.android.webview",
      "package:org.chromium.webview_shell",
    ].join("\n"),
    dumpsysWebViewUpdateRaw: [
      "Current WebView Update Service state",
      "  Current WebView package (name, version): (com.android.webview, 157.0.8103.78)",
      "  Number of relros started: 1",
      "  Number of relros finished: 1",
      "  WebView package dirty: false",
      "  Any WebView package installed: true",
      "  WebView packages:",
      "    Valid package com.android.webview (versionName: 157.0.8103.78, versionCode: 810307807) is installed/enabled for all users",
    ].join("\n"),
    dumpsysWebViewPkgRaw: [
      "    versionCode=810307807 minSdk=29 targetSdk=36",
      "    versionName=157.0.8103.78",
    ].join("\n"),
    screencapPngBytes: richPng,
  };
}

test("Gate H dry-run produces reproducible DAG-CBOR CIDv1 receipt offline with 7 negative self-checks", () => {
  const run1 = runCuttlefishInteractiveGuiVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });
  const run2 = runCuttlefishInteractiveGuiVerification({ repoRoot: REPO_ROOT, mode: "dry-run" });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, CUTTLEFISH_GUI_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, CUTTLEFISH_GUI_RECEIPT_CID_TYPE);
  assert.equal(run1.mode, "dry-run");
  assert.equal(run1.evidenceLevel, "cuttlefish");
  assert.equal(run1.interactiveCuttlefishGuiVerifiedCount, 0);
  assert.equal(run1.liveExecution.executed, false);
  assert.equal(run1.negativeSelfChecks.allPassed, true);
  assert.equal(run1.negativeSelfChecks.count, 7);
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.noMacOsGuiVerification, true);
  assert.equal(run1.zeroRawPngCommitted, true);
  assert.equal(run1.zeroPrivateKeyMaterialConfirmed, true);
  assert.equal(run1.forbiddenTokensAbsent, true);

  const verified = verifyCuttlefishInteractiveGuiReceipt(run1, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: false,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.interactiveCuttlefishGuiVerifiedCount, 0);

  // Dry-run receipt MUST fail if live execution is required
  assertGateHError(
    () =>
      verifyCuttlefishInteractiveGuiReceipt(run1, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("Gate H live-gad-cuttlefish mode with snapshot verifies L7.2, L9.1, L9.4 and seals interactiveCuttlefishGuiVerifiedCount=3", () => {
  const snapshot = buildSyntheticLiveSnapshot();
  const receipt = runCuttlefishInteractiveGuiVerification({
    repoRoot: REPO_ROOT,
    mode: "live-gad-cuttlefish",
    snapshotOverride: snapshot,
  });

  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.summary.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.executed, true);
  assert.equal(receipt.liveExecution.status, "live-cuttlefish-gui-verified");
  assert.equal(receipt.liveExecution.l72SurfaceFlinger?.screencap.nonBlankConfirmed, true);
  assert.equal(receipt.liveExecution.l72SurfaceFlinger?.screencap.width, 128);
  assert.equal(receipt.liveExecution.l72SurfaceFlinger?.screencap.height, 72);
  assert.equal(receipt.liveExecution.l91SystemUiLauncher?.requiredProcessesRunning.awaiHome, true);
  assert.equal(receipt.liveExecution.l94WebView157?.webViewMajorVersion, 157);

  const verified = verifyCuttlefishInteractiveGuiReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(verified.physicalScorePct, 0);

  // Post-seal tamper fails closed
  const tampered = structuredClone(receipt);
  tampered.note = "tampered after sealing";
  assertGateHError(
    () =>
      verifyCuttlefishInteractiveGuiReceipt(tampered, {
        repoRoot: REPO_ROOT,
        requireLiveExecution: true,
      }),
    "ERR_RECEIPT_CID_MISMATCH",
  );
});

test("Gate H fail-closed negative guards reject physical serial, non-vsoc, blank/corrupt screencap, WebView < 157, and physicalScorePct != 0", () => {
  // 1. Physical ADB serial refusal
  assertGateHError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp",
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateHError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: "127.0.0.1:6521",
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );

  // 2. Non-vsoc device refusal
  assertGateHError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: "Generic_x86_64",
        buildRelease: EXPECTED_CUTTLEFISH_RELEASE,
      }),
    "ERR_CUTTLEFISH_DEVICE_MISMATCH",
  );

  // 3. Non-Android-17 release refusal
  assertGateHError(
    () =>
      assertAllowedCuttlefishAdbTarget({
        serial: ALLOWED_GAD_CUTTLEFISH_SERIAL,
        productDevice: EXPECTED_CUTTLEFISH_DEVICE,
        buildRelease: "15",
      }),
    "ERR_CUTTLEFISH_RELEASE_MISMATCH",
  );

  // 4. Corrupt PNG magic & bad IHDR CRC & bounds mismatch & blank PNG
  assertGateHError(
    () => parseAndValidatePngScreencap(Buffer.from("JFIF_NOT_PNG_0000000000000000000000000")),
    "ERR_SCREENCAP_INVALID_PNG",
  );
  const blankPng = buildSyntheticRgbaPng(64, 64, () => [255, 255, 255, 255]);
  assertGateHError(
    () => parseAndValidatePngScreencap(blankPng, { width: 64, height: 64 }),
    "ERR_SCREENCAP_BLANK_OR_LOW_ENTROPY",
  );
  const richPng = buildSyntheticRgbaPng(64, 64, (x, y) => [x * 4, y * 4, (x + y) * 2, 255]);
  assertGateHError(
    () => parseAndValidatePngScreencap(richPng, { width: 1920, height: 1080 }),
    "ERR_SCREENCAP_BOUNDS_MISMATCH",
  );
  const badCrcPng = Buffer.from(richPng);
  badCrcPng[29] ^= 0xff; // flip byte in IHDR CRC
  assertGateHError(() => parseAndValidatePngScreencap(badCrcPng), "ERR_SCREENCAP_INVALID_PNG");

  // 5. Missing SurfaceFlinger system layers & missing Launcher/SystemUI process
  assertGateHError(
    () =>
      parseL72SurfaceFlingerEvidence({
        sfListRaw: "Layer1\nLayer2\nLayer3\nLayer4\nLayer5\n",
        sfDisplayIdRaw: 'Display 1 (HWC display 0): displayName="CrosvmDisplay"',
        wmSizeRaw: "Physical size: 64x64",
        wmDensityRaw: "Physical density: 160",
        dumpsysDisplayRaw: "renderFrameRate 60.0 committedState ON",
        screencapPngBytes: richPng,
      }),
    "ERR_L72_SURFACEFLINGER_MISSING_SYSTEM_LAYERS",
  );
  assertGateHError(
    () =>
      parseL91SystemUiLauncherEvidence({
        pmPackagesRaw: "package:com.android.systemui\npackage:com.android.launcher3\n",
        psRaw: "u0_a89 1 1 0 0 0 0 S com.android.systemui\n",
        windowDisplaysRaw: "Display: mDisplayId=0\nmSleeping=false\n",
      }),
    "ERR_L91_REQUIRED_PACKAGE_MISSING",
  );

  // 6. WebView < 157 and dirty WebView provider refusal
  assertGateHError(
    () =>
      parseL94WebView157Evidence({
        pmPackagesRaw: "package:com.android.webview\npackage:org.chromium.webview_shell\n",
        psRaw:
          "u0_a68 5460 612 0 0 0 0 S org.chromium.webview_shell\n" +
          "u0_i9014 5491 1235 0 0 0 0 S org.chromium.webview_shell:com.android.webview:sandboxed_process0\n",
        dumpsysWebViewPkgRaw: "versionCode=600000000\nversionName=156.9.9999.1\n",
        dumpsysWebViewUpdateRaw:
          "Current WebView package (name, version): (com.android.webview, 156.9.9999.1)\n" +
          "Number of relros finished: 1\n" +
          "WebView package dirty: false\n" +
          "Valid package com.android.webview (versionName: 156.9.9999.1) is installed/enabled for all users\n",
      }),
    "ERR_WEBVIEW_VERSION_TOO_OLD",
  );
  assertGateHError(
    () =>
      parseL94WebView157Evidence({
        pmPackagesRaw: "package:com.android.webview\npackage:org.chromium.webview_shell\n",
        psRaw:
          "u0_a68 5460 612 0 0 0 0 S org.chromium.webview_shell\n" +
          "u0_i9014 5491 1235 0 0 0 0 S org.chromium.webview_shell:com.android.webview:sandboxed_process0\n",
        dumpsysWebViewPkgRaw: "versionCode=810307807\nversionName=157.0.8103.78\n",
        dumpsysWebViewUpdateRaw:
          "Current WebView package (name, version): (com.android.webview, 157.0.8103.78)\n" +
          "Number of relros finished: 1\n" +
          "WebView package dirty: true\n" +
          "Valid package com.android.webview (versionName: 157.0.8103.78) is installed/enabled for all users\n",
      }),
    "ERR_WEBVIEW_PROVIDER_INVALID",
  );

  // 7. KOTOBA-296 physicalScorePct != 0, strictHardwareVerified=true, retired Linux VM, 4Kn, forbidden tokens
  assertGateHError(
    () =>
      runCuttlefishInteractiveGuiVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        requestedPhysicalScorePct: 25,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateHError(
    () =>
      runCuttlefishInteractiveGuiVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        strictHardwareVerifiedOverride: true,
      }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateHError(
    () =>
      runCuttlefishInteractiveGuiVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        vmKindOverride: "awai-vm-linux",
      }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateHError(
    () =>
      runCuttlefishInteractiveGuiVerification({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        logicalSectorBytesOverride: 4096,
      }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
  assertGateHError(
    () => assertForbiddenTokensAbsentFromReceipt({ host: "7735hs-609d34" }),
    "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
  );
});

test("Gate H CLI parser & subprocess E2E reject prohibited flags and round-trip --mode dry-run", () => {
  assertGateHError(
    () => parseCuttlefishGuiCliArgs(["--serial", "adb-LXYMQR720265220-x"]),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertGateHError(
    () => parseCuttlefishGuiCliArgs(["--physical-score-pct", "10"]),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertGateHError(
    () => parseCuttlefishGuiCliArgs(["--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  assertGateHError(
    () => parseCuttlefishGuiCliArgs(["--ssh-host", "7735hs-609d34"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-gate-h-test-"));
  try {
    const outFile = join(tmpDir, "gate-h-dry.json");
    const stdout = execFileSync(
      process.execPath,
      [GATE_H_SCRIPT, "--mode", "dry-run", "--write-evidence", outFile],
      { encoding: "utf8" },
    );
    const parsed = JSON.parse(stdout) as CuttlefishGuiReceiptOutput;
    assert.equal(parsed.mode, "dry-run");
    assert.equal(parsed.physicalScorePct, 0);

    const verifyOut = execFileSync(process.execPath, [GATE_H_SCRIPT, "--verify", outFile], {
      encoding: "utf8",
    });
    const verified = JSON.parse(verifyOut) as { verified: boolean; receiptCid: string };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, parsed.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  let errCode = "";
  try {
    execFileSync(
      process.execPath,
      [GATE_H_SCRIPT, "--serial", "adb-LXYMQR720265220-xFybnY._adb-tls-connect._tcp"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    errCode = (JSON.parse(stderr) as { errorCode: string }).errorCode;
  }
  assert.equal(errCode, "ERR_FORBIDDEN_ADB_SERIAL");
});

test("committed Gate H live Cuttlefish GUI receipt passes CIDv1, 3/3 GUI, and KOTOBA-296 anti-conflation checks", () => {
  const raw = readFileSync(COMMITTED_GATE_H_EVIDENCE, "utf8");
  assertForbiddenTokensAbsentFromReceipt(raw);
  const receipt = JSON.parse(raw) as CuttlefishGuiReceiptOutput;

  const verified = verifyCuttlefishInteractiveGuiReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(verified.interactiveCuttlefishGuiVerifiedCount, 3);
  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.evidenceLevel, "cuttlefish");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.liveExecution.targetIdentity?.serial, "127.0.0.1:6520");
  assert.equal(receipt.liveExecution.targetIdentity?.productDevice, "vsoc_x86_64_only");
  assert.equal(receipt.liveExecution.targetIdentity?.buildRelease, "17");
  assert.equal(receipt.liveExecution.l72SurfaceFlinger?.screencap.nonBlankConfirmed, true);
  assert.equal(receipt.liveExecution.l91SystemUiLauncher?.requiredProcessesRunning.awaiHome, true);
  assert.ok((receipt.liveExecution.l94WebView157?.webViewMajorVersion ?? 0) >= 157);
});
