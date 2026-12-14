import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  ABS_MT_POSITION_X,
  ABS_MT_POSITION_Y,
  ABS_MT_SLOT,
  ABS_MT_TRACKING_ID,
  buildAv1SequenceHeaderObuBytes,
  buildOpusHeadBytes,
  buildVp9KeyframeHeaderBytes,
  computeFiveWayCapabilityIntersection,
  deriveDeterministicUiShellSigner,
  encodeLinuxInputEvent,
  EV_ABS,
  EV_KEY,
  EV_REL,
  EV_SYN,
  MAX_EVDEV_EVENTS_PER_FRAME,
  normalizeEvdevInputStream,
  parseAndVerifyStrictCspHeader,
  parseUiShellCliArgs,
  REL_X,
  runLineageos24UiShellContractsVerification,
  signDappLaunchManifest,
  signMeijiSystemNotification,
  SYN_REPORT,
  UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE,
  UI_SHELL_CONTRACTS_RECEIPT_SCHEMA,
  UI_SHELL_HEADLESS_SURFACE_IDS,
  UiShellContractsVerifierError,
  validateStrictUtf8Bytes,
  verifyBoundedUtf8TextEditor,
  verifyBrowserOriginAndNavigationPolicy,
  verifyDappLaunchGreenCrossContract,
  verifyJapaneseImeStateMachine,
  verifyLineageos24UiShellContractsReceipt,
  verifyMediaCodecHeaderBounds,
  verifyMeijiLauncherAndDockDispatch,
  verifyMeijiNotificationChannel,
  verifyMeijiSettingsWriteAndStatusArea,
  verifySandboxedFilePickerContract,
  type FiveWayCapabilityGrants,
  type UiShellContractsReceiptOutput,
} from "./verify-lineageos24-ui-shell-contracts.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const VERIFIER_SCRIPT_PATH = resolve(REPO_ROOT, "tools/verify-lineageos24-ui-shell-contracts.mts");
const COMMITTED_UI_SHELL_EVIDENCE_PATH = resolve(
  REPO_ROOT,
  "docs/evidence/7735hs-ui-shell-contracts-20261215.json",
);

function assertUiShellErrorCode(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof UiShellContractsVerifierError,
      `Expected UiShellContractsVerifierError, got ${String(err)}`,
    );
    assert.equal(
      err.code,
      expectedCode,
      `Expected error code ${expectedCode}, got ${err.code}: ${err.message}`,
    );
    return true;
  });
}

test("Gate G UI/Shell/WebView headless verifier produces deterministic DAG-CBOR CIDv1 receipt with zero inflation", () => {
  const run1 = runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, dryRun: true });
  const run2 = runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, dryRun: true });

  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.dagCborByteLength, run2.dagCborByteLength);
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.schema, UI_SHELL_CONTRACTS_RECEIPT_SCHEMA);
  assert.equal(run1.receiptCidType, UI_SHELL_CONTRACTS_RECEIPT_CID_TYPE);
  assert.equal(run1.evidenceLevel, "headless-protocol-contract");

  // Strict KOTOBA-296 anti-inflation invariants
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.interactiveCuttlefishGuiVerified, false);
  assert.equal(run1.promotesToImplementedInOracleOrQemu, false);
  assert.equal(run1.vmKind, "awai-vm-android");
  assert.equal(run1.noLinuxVmPremise, true);
  assert.equal(run1.noAospRuntimeFallback, true);
  assert.equal(run1.runtimeFallbackToLineageOs, false);
  assert.equal(run1.logicalSectorBytes, 512);
  assert.equal(run1.reject4Kn, true);

  // Surface flags & counts
  assert.equal(run1.summary.allHeadlessContractsPassed, true);
  assert.equal(run1.summary.headlessProtocolContractVerifiedCount, 3);
  assert.equal(run1.summary.interactiveCuttlefishGuiVerifiedCount, 0);
  assert.equal(run1.summary.promotesToImplementedInOracleOrQemu, false);
  assert.equal(run1.summary.preservedRemainingPreHardwareGapCount, 3);
  assert.equal(run1.summary.preservedPhysicalOnlyCount, 5);
  assert.deepEqual(run1.verifiedHeadlessSurfaceIds, [...UI_SHELL_HEADLESS_SURFACE_IDS]);
  assert.equal(run1.summary.totalChecksPassed, run1.summary.totalChecks);
  assert.ok(run1.summary.totalPositiveChecks >= 10);
  assert.ok(run1.summary.totalNegativeChecks >= 20);
  assert.equal(run1.summary.zeroPrivateKeyMaterialConfirmed, true);

  for (const sr of run1.surfaceResults) {
    assert.equal(sr.passed, true);
    assert.equal(sr.headlessProtocolContractVerified, true);
    assert.equal(sr.interactiveCuttlefishGuiVerified, false);
    assert.equal(sr.gapVerifierChecksPassed, true);
    assert.equal(sr.promotesToImplementedInOracleOrQemu, false);
    assert.equal(sr.physicalScorePct, 0);
    assert.equal(sr.strictHardwareVerified, false);
    assert.equal(sr.requiresOwnerPhysicalGate, true);
  }

  const verified = verifyLineageos24UiShellContractsReceipt(run1, { repoRoot: REPO_ROOT });
  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, run1.receiptCid);
  assert.equal(verified.headlessProtocolContractVerifiedCount, 3);
  assert.equal(verified.interactiveCuttlefishGuiVerified, false);
  assert.equal(verified.physicalScorePct, 0);
  assert.equal(verified.strictHardwareVerified, false);
  assert.equal(verified.requiresOwnerPhysicalGate, true);
});

test("L7.2 direct verifiers: evdev/HID/touchpad normalizer, strict UTF-8 text editor, and Japanese IME FSM", () => {
  // 2-finger pinch recognition
  const pinchStream = Buffer.concat([
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 0, type: EV_ABS, code: ABS_MT_SLOT, value: 0 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 0, type: EV_ABS, code: ABS_MT_TRACKING_ID, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 0, type: EV_ABS, code: ABS_MT_POSITION_X, value: 200 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 0, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 200 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 100, type: EV_ABS, code: ABS_MT_SLOT, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 100, type: EV_ABS, code: ABS_MT_TRACKING_ID, value: 2 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 100, type: EV_ABS, code: ABS_MT_POSITION_X, value: 400 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 100, type: EV_ABS, code: ABS_MT_POSITION_Y, value: 200 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 200, type: EV_ABS, code: ABS_MT_SLOT, value: 0 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 200, type: EV_ABS, code: ABS_MT_POSITION_X, value: 120 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 300, type: EV_ABS, code: ABS_MT_SLOT, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 300, type: EV_ABS, code: ABS_MT_POSITION_X, value: 480 }),
    encodeLinuxInputEvent({ tvSec: 1, tvUsec: 400, type: EV_SYN, code: SYN_REPORT, value: 0 }),
  ]);
  const pinch = normalizeEvdevInputStream(pinchStream, { layout: "us-qwerty" });
  assert.equal(pinch.touchpadGesture, "two-finger-pinch");
  assert.equal(pinch.activeSlotCount, 2);

  // Dvorak layout mapping check (D5)
  const dvorakStream = Buffer.concat([
    encodeLinuxInputEvent({ tvSec: 2, tvUsec: 0, type: EV_KEY, code: 31, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 2, tvUsec: 100, type: EV_SYN, code: SYN_REPORT, value: 0 }),
  ]);
  assert.equal(normalizeEvdevInputStream(dvorakStream, { layout: "dvorak" }).keyEvents[0].keyName, "KeyO");

  // Non-monotonic timestamp rejected
  const backTime = Buffer.concat([
    encodeLinuxInputEvent({ tvSec: 10, tvUsec: 500, type: EV_KEY, code: 30, value: 1 }),
    encodeLinuxInputEvent({ tvSec: 10, tvUsec: 100, type: EV_SYN, code: SYN_REPORT, value: 0 }),
  ]);
  assertUiShellErrorCode(() => normalizeEvdevInputStream(backTime), "ERR_EVDEV_NON_MONOTONIC_TIMESTAMP");

  // Unbounded event flood rejected
  const flood: Buffer[] = [];
  for (let i = 0; i < MAX_EVDEV_EVENTS_PER_FRAME + 1; i++) {
    flood.push(encodeLinuxInputEvent({ tvSec: 5, tvUsec: i, type: EV_REL, code: REL_X, value: 1 }));
  }
  flood.push(encodeLinuxInputEvent({ tvSec: 5, tvUsec: 9999, type: EV_SYN, code: SYN_REPORT, value: 0 }));
  assertUiShellErrorCode(() => normalizeEvdevInputStream(Buffer.concat(flood)), "ERR_INPUT_EVENT_FLOOD");

  // Malformed UTF-8 sequences rejected (truncated 3-byte Japanese char, overlong, >U+10FFFF)
  assertUiShellErrorCode(() => validateStrictUtf8Bytes(Uint8Array.from([0xe6, 0x97])), "ERR_UTF8_MALFORMED_SEQUENCE");
  assertUiShellErrorCode(() => validateStrictUtf8Bytes(Uint8Array.from([0xe0, 0x80, 0xaf])), "ERR_UTF8_MALFORMED_SEQUENCE");
  assertUiShellErrorCode(() => validateStrictUtf8Bytes(Uint8Array.from([0xf4, 0x90, 0x80, 0x80])), "ERR_UTF8_MALFORMED_SEQUENCE");

  // Text editor overflow & out-of-bounds cursor
  assertUiShellErrorCode(
    () => verifyBoundedUtf8TextEditor([{ kind: "insert-utf8", bytes: Buffer.from("あいうえお", "utf8") }], 6),
    "ERR_TEXT_BUFFER_OVERFLOW",
  );
  assertUiShellErrorCode(
    () => verifyBoundedUtf8TextEditor([{ kind: "move-cursor", scalarIndex: 5 }], 64),
    "ERR_TEXT_CURSOR_OUT_OF_BOUNDS",
  );

  // Japanese IME focus steal & candidate OOB
  assertUiShellErrorCode(
    () =>
      verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-a",
        activeFocusedUid: 10100,
        imeGrantApproved: true,
        steps: [
          {
            action: "start-preedit",
            senderUid: 10050,
            targetWindowId: "win-b",
            targetUid: 10100,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("かな", "utf8"),
          },
        ],
      }),
    "ERR_IME_FOCUS_STEAL_REJECTED",
  );
  assertUiShellErrorCode(
    () =>
      verifyJapaneseImeStateMachine({
        imeServiceUid: 10050,
        activeFocusedWindowId: "win-a",
        activeFocusedUid: 10100,
        imeGrantApproved: true,
        steps: [
          {
            action: "start-preedit",
            senderUid: 10050,
            targetWindowId: "win-a",
            targetUid: 10100,
            windowHasInputFocus: true,
            preeditBytes: Buffer.from("かな", "utf8"),
          },
          {
            action: "open-candidates",
            senderUid: 10050,
            targetWindowId: "win-a",
            targetUid: 10100,
            windowHasInputFocus: true,
            candidates: ["仮名"],
          },
          {
            action: "convert",
            senderUid: 10050,
            targetWindowId: "win-a",
            targetUid: 10100,
            windowHasInputFocus: true,
            candidateIndex: 5,
          },
        ],
      }),
    "ERR_IME_CANDIDATE_INDEX_OOB",
  );
});

test("L9.1 direct verifiers: 5-way capability intersection, Meiji launcher/dock, notification channel, and settings shell", () => {
  const signer = deriveDeterministicUiShellSigner("unit-meiji-signer");
  const validCid = "bafyreihccrcicvsb62oeupgoy3xb3xxx6ocucpo47hg5pgv3qvfthsuyem";
  const sharedGrants: FiveWayCapabilityGrants = {
    manifestCapabilities: ["awai.cap.launcher.launch_app", "awai.cap.extra"],
    selinuxContextCapabilities: ["awai.cap.launcher.launch_app"],
    kotobaGrantCapabilities: ["awai.cap.launcher.launch_app"],
    greenCrossPolicyCapabilities: ["awai.cap.launcher.launch_app"],
    ownerOrSessionCapabilities: ["awai.cap.launcher.launch_app"],
  };
  assert.deepEqual(computeFiveWayCapabilityIntersection(sharedGrants), ["awai.cap.launcher.launch_app"]);

  // Wildcard capability rejected
  assertUiShellErrorCode(
    () =>
      computeFiveWayCapabilityIntersection({
        ...sharedGrants,
        manifestCapabilities: ["awai.cap.*"],
      }),
    "ERR_MEIJI_AMBIENT_CAPABILITY_FORBIDDEN",
  );

  // Otehon launcher fallback rejected
  assertUiShellErrorCode(
    () =>
      verifyMeijiLauncherAndDockDispatch({
        callerPackage: "network.awai.home",
        targetPackage: "network.itonami.app",
        targetBundleCid: validCid,
        intentAction: "awai.intent.action.LAUNCH_MAIN",
        requiredCapability: "awai.cap.launcher.launch_app",
        grants: sharedGrants,
        dockPinnedPackages: ["network.itonami.app"],
        interactionTransitions: [["IDLE", "FOCUSED"]],
        otehonLauncherFallback: true,
      }),
    "ERR_OTEHON_RUNTIME_FALLBACK",
  );

  // Spoofed system notification signature fails closed even with system UID
  const sysCap = "awai.cap.notification.post_system_critical";
  const sysGrants: FiveWayCapabilityGrants = {
    manifestCapabilities: [sysCap],
    selinuxContextCapabilities: [sysCap],
    kotobaGrantCapabilities: [sysCap],
    greenCrossPolicyCapabilities: [sysCap],
    ownerOrSessionCapabilities: [sysCap],
  };
  const validSig = signMeijiSystemNotification(
    "awai.sys.chan",
    "network.awai.home",
    1000,
    "Status",
    "All clear",
    signer,
  );
  assert.equal(
    verifyMeijiNotificationChannel({
      channelId: "awai.sys.chan",
      channelClass: "SYSTEM_CRITICAL",
      callerPackage: "network.awai.home",
      callerUid: 1000,
      title: "Status",
      body: "All clear",
      grants: sysGrants,
      systemSignatureBase64: validSig,
      trustedSystemSpkiDer: signer.spkiDer,
    }).channelClass,
    "SYSTEM_CRITICAL",
  );

  assertUiShellErrorCode(
    () =>
      verifyMeijiNotificationChannel({
        channelId: "awai.sys.chan",
        channelClass: "SYSTEM_CRITICAL",
        callerPackage: "network.awai.home",
        callerUid: 1000,
        title: "Tampered Title",
        body: "All clear",
        grants: sysGrants,
        systemSignatureBase64: validSig,
        trustedSystemSpkiDer: signer.spkiDer,
      }),
    "ERR_MEIJI_NOTIFICATION_SPOOF_ELEVATION",
  );

  // Ambient settings write rejected
  assertUiShellErrorCode(
    () =>
      verifyMeijiSettingsWriteAndStatusArea({
        callerPackage: "network.awai.home",
        settingKey: "system.unknown.backdoor",
        settingValue: "1",
        grants: sharedGrants,
        requiresOwnerApproval: false,
        ownerApprovalVerified: false,
        statusArea: {
          readOnlyProjection: true,
          networkState: "egress-off",
          egressDefault: "off",
          batteryPct: 90,
          clockIsoUtc: "2026-12-15T00:00:00Z",
        },
      }),
    "ERR_MEIJI_AMBIENT_SETTINGS_WRITE",
  );
});

test("L9.4 direct verifiers: HTTPS-only, strict CSP, file-picker jail, VP9/AV1/Opus headers, and dApp Green-Cross", () => {
  // HTTP downgrade & javascript: scheme rejected
  assertUiShellErrorCode(
    () =>
      verifyBrowserOriginAndNavigationPolicy({
        url: "http://example.org/",
        tlsVersion: "1.3",
        tabPartitionOrigin: "http://example.org",
        cssomStylesheetOrigin: "https://example.org",
        domSnapshotText: "<p>hi</p>",
        tabCount: 1,
        bookmarkCount: 0,
      }),
    "ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN",
  );
  assertUiShellErrorCode(
    () =>
      verifyBrowserOriginAndNavigationPolicy({
        url: "javascript:alert(1)",
        tlsVersion: "1.3",
        tabPartitionOrigin: "null",
        cssomStylesheetOrigin: "https://example.org",
        domSnapshotText: "",
        tabCount: 1,
        bookmarkCount: 0,
      }),
    "ERR_BROWSER_UNSAFE_SCHEME_FORBIDDEN",
  );

  // CSP unsafe-eval & duplicate directive rejected
  assertUiShellErrorCode(
    () =>
      parseAndVerifyStrictCspHeader(
        "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      ),
    "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
  );
  assertUiShellErrorCode(
    () =>
      parseAndVerifyStrictCspHeader(
        "default-src 'self'; default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      ),
    "ERR_CSP_DUPLICATE_DIRECTIVE",
  );

  // File picker traversal (%2e%2e) & missing gesture rejected
  assertUiShellErrorCode(
    () =>
      verifySandboxedFilePickerContract({
        triggeredByUserGesture: true,
        allowedRootPrefix: "/user/downloads",
        requestedPath: "/user/downloads/%2e%2e/secret.key",
        explicitGrantPath: "/user/downloads/%2e%2e/secret.key",
        explicitGrantMode: "read",
        requestedMode: "read",
        isSymlink: false,
        fileSizeBytes: 128,
        maxFileSizeBytes: 1024,
      }),
    "ERR_FILE_PICKER_PATH_TRAVERSAL",
  );
  assertUiShellErrorCode(
    () =>
      verifySandboxedFilePickerContract({
        triggeredByUserGesture: false,
        allowedRootPrefix: "/user/downloads",
        requestedPath: "/user/downloads/doc.pdf",
        explicitGrantPath: "/user/downloads/doc.pdf",
        explicitGrantMode: "read",
        requestedMode: "read",
        isSymlink: false,
        fileSizeBytes: 128,
        maxFileSizeBytes: 1024,
      }),
    "ERR_FILE_PICKER_UNGRANTED_ACCESS",
  );

  // Media codec header malformed & unapproved codec rejected
  assertUiShellErrorCode(
    () =>
      verifyMediaCodecHeaderBounds({
        codec: "Opus",
        headerBytes: Buffer.from("BadMagic1234567890123"),
        declaredFrameBytes: 512,
      }),
    "ERR_MEDIA_HEADER_MALFORMED",
  );
  assertUiShellErrorCode(
    () =>
      verifyMediaCodecHeaderBounds({
        codec: "AV1",
        headerBytes: buildAv1SequenceHeaderObuBytes({
          seqProfile: 0,
          maxWidth: 9000,
          maxHeight: 5000,
          bitDepth: 10,
        }),
        declaredFrameBytes: 1024,
      }),
    "ERR_MEDIA_DIMENSION_OUT_OF_BOUNDS",
  );
  assertUiShellErrorCode(
    () =>
      verifyMediaCodecHeaderBounds({
        codec: "MPEG2",
        headerBytes: buildOpusHeadBytes({ channels: 2, preSkip: 0, inputSampleRate: 48000 }),
        declaredFrameBytes: 1024,
      }),
    "ERR_MEDIA_CODEC_UNAPPROVED",
  );

  // dApp launch WebView < 157 & Credential Card DOM leak rejected
  const publisher = deriveDeterministicUiShellSigner("unit-dapp-pub");
  const cid = "bafyreihccrcicvsb62oeupgoy3xb3xxx6ocucpo47hg5pgv3qvfthsuyem";
  const url = `https://itonami.cloud/dapp/${cid}`;
  const sig = signDappLaunchManifest("network.itonami.demo", cid, url, publisher);
  const dappGrants: FiveWayCapabilityGrants = {
    manifestCapabilities: ["awai.cap.dapp.launch"],
    selinuxContextCapabilities: ["awai.cap.dapp.launch"],
    kotobaGrantCapabilities: ["awai.cap.dapp.launch"],
    greenCrossPolicyCapabilities: ["awai.cap.dapp.launch"],
    ownerOrSessionCapabilities: ["awai.cap.dapp.launch"],
  };
  assertUiShellErrorCode(
    () =>
      verifyDappLaunchGreenCrossContract({
        dappId: "network.itonami.demo",
        bundleCid: cid,
        launchUrl: url,
        webviewMajorVersion: 140,
        egressMode: "off",
        egressReviewedByGreenCross: true,
        egressOwnerApproved: false,
        isolatedRendererProcess: true,
        siteIsolationEnabled: true,
        noAospRuntimeFallback: true,
        credentialCardPrivateKeyExportable: false,
        credentialCardInjectedIntoDom: false,
        domSnapshotText: "<p>ok</p>",
        ipcPayloadText: "{}",
        grants: dappGrants,
        manifestSignatureBase64: sig,
        trustedPublisherSpkiDer: publisher.spkiDer,
      }),
    "ERR_WEBVIEW_VERSION_TOO_OLD",
  );
  assertUiShellErrorCode(
    () =>
      verifyDappLaunchGreenCrossContract({
        dappId: "network.itonami.demo",
        bundleCid: cid,
        launchUrl: url,
        webviewMajorVersion: 157,
        egressMode: "off",
        egressReviewedByGreenCross: true,
        egressOwnerApproved: false,
        isolatedRendererProcess: true,
        siteIsolationEnabled: true,
        noAospRuntimeFallback: true,
        credentialCardPrivateKeyExportable: false,
        credentialCardInjectedIntoDom: false,
        domSnapshotText: "<p>credential_card_token=secret_12345</p>",
        ipcPayloadText: "{}",
        grants: dappGrants,
        manifestSignatureBase64: sig,
        trustedPublisherSpkiDer: publisher.spkiDer,
      }),
    "ERR_ADR0093_CREDENTIAL_LEAK_IN_DOM_OR_URL",
  );

  // Sanity check VP9 valid builder
  const vp9Ok = verifyMediaCodecHeaderBounds({
    codec: "VP9",
    headerBytes: buildVp9KeyframeHeaderBytes({ profile: 0, width: 1280, height: 720 }),
    declaredFrameBytes: 4096,
  });
  assert.equal(vp9Ok.summary.width, 1280);
});

test("fail-closed anti-inflation, physical promotion, 4Kn, awai-vm-linux, tamper, secret leak, and CLI guards", () => {
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, requestedPhysicalScorePct: 10 }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, strictHardwareVerifiedOverride: true }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, requiresOwnerPhysicalGateOverride: false }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, claimInteractiveCuttlefishGuiVerified: true }),
    "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, promoteToImplementedOverride: true }),
    "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, logicalSectorBytesOverride: 4096 }),
    "ERR_SECTOR_SIZE_NOT_512E",
  );
  assertUiShellErrorCode(
    () => runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, vmKindOverride: "awai-vm-linux" }),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );

  // Post-seal tamper and anti-inflation mutation checks
  const baseline = runLineageos24UiShellContractsVerification({ repoRoot: REPO_ROOT, dryRun: true });
  const tampered = structuredClone(baseline);
  tampered.note = "tampered note";
  assertUiShellErrorCode(
    () => verifyLineageos24UiShellContractsReceipt(tampered, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_CID_MISMATCH",
  );

  const inflatedGui = structuredClone(baseline) as unknown as Record<string, unknown>;
  inflatedGui.interactiveCuttlefishGuiVerified = true;
  assertUiShellErrorCode(
    () =>
      verifyLineageos24UiShellContractsReceipt(
        inflatedGui as unknown as UiShellContractsReceiptOutput,
        { repoRoot: REPO_ROOT },
      ),
    "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
  );

  const leaked = structuredClone(baseline);
  leaked.note = ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic"].join("");
  assertUiShellErrorCode(
    () => verifyLineageos24UiShellContractsReceipt(leaked, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_SECRET_LEAK",
  );

  // CLI guards
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--4kn"]), "ERR_SECTOR_SIZE_NOT_512E");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--linux-vm"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--vm-kind=awai-vm-linux"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--physical-score-pct", "50"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--skip-owner-physical-gate"]), "ERR_PHYSICAL_GATE_VIOLATION");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--promote-to-implemented"]), "ERR_ANTI_INFLATION_GUI_UNVERIFIED");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--claim-cuttlefish-gui-verified"]), "ERR_ANTI_INFLATION_GUI_UNVERIFIED");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--allow-otehon-fallback"]), "ERR_OTEHON_RUNTIME_FALLBACK");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--allow-egress"]), "ERR_GREEN_CROSS_EGRESS_FORBIDDEN");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--export-private-key"]), "ERR_ADR0093_KEY_EXPORT_FORBIDDEN");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--out", "7735hs-609d34.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--out", "glkvm.local.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  assertUiShellErrorCode(() => parseUiShellCliArgs(["--unknown-flag"]), "ERR_UNKNOWN_FLAG");
});

test("CLI subprocess E2E: --dry-run, --out + --verify round-trip, and fail-closed non-zero exit", () => {
  const dryStdout = execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--dry-run"], {
    encoding: "utf8",
  });
  const dryJson = JSON.parse(dryStdout) as UiShellContractsReceiptOutput;
  assert.equal(dryJson.mode, "dry-run");
  assert.equal(dryJson.physicalScorePct, 0);
  assert.equal(dryJson.strictHardwareVerified, false);
  assert.equal(dryJson.requiresOwnerPhysicalGate, true);
  assert.equal(dryJson.interactiveCuttlefishGuiVerified, false);
  assert.equal(dryJson.summary.headlessProtocolContractVerifiedCount, 3);

  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-ui-shell-contracts-test-"));
  try {
    const outFile = join(tmpDir, "ui-shell.json");
    const sealStdout = execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--out", outFile], {
      encoding: "utf8",
    });
    const sealed = JSON.parse(sealStdout) as UiShellContractsReceiptOutput;
    assert.equal(sealed.mode, "seal");

    const verifyStdout = execFileSync(
      process.execPath,
      [VERIFIER_SCRIPT_PATH, "--verify", outFile],
      { encoding: "utf8" },
    );
    const verified = JSON.parse(verifyStdout) as {
      verified: boolean;
      receiptCid: string;
      headlessProtocolContractVerifiedCount: number;
      interactiveCuttlefishGuiVerified: boolean;
      physicalScorePct: number;
    };
    assert.equal(verified.verified, true);
    assert.equal(verified.receiptCid, sealed.receiptCid);
    assert.equal(verified.headlessProtocolContractVerifiedCount, 3);
    assert.equal(verified.interactiveCuttlefishGuiVerified, false);
    assert.equal(verified.physicalScorePct, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  let failedCode = "";
  try {
    execFileSync(process.execPath, [VERIFIER_SCRIPT_PATH, "--promote-to-implemented"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = (err as { stderr?: string }).stderr ?? "";
    const parsed = JSON.parse(stderr) as { ok: boolean; errorCode: string };
    assert.equal(parsed.ok, false);
    failedCode = parsed.errorCode;
  }
  assert.equal(failedCode, "ERR_ANTI_INFLATION_GUI_UNVERIFIED");
});

test("committed evidence receipt docs/evidence/7735hs-ui-shell-contracts-20261215.json passes CIDv1 and KOTOBA-296 anti-inflation checks", () => {
  const raw = readFileSync(COMMITTED_UI_SHELL_EVIDENCE_PATH, "utf8");
  const receipt = JSON.parse(raw) as UiShellContractsReceiptOutput;
  const verified = verifyLineageos24UiShellContractsReceipt(receipt, { repoRoot: REPO_ROOT });

  assert.equal(verified.verified, true);
  assert.equal(verified.receiptCid, receipt.receiptCid);
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.interactiveCuttlefishGuiVerified, false);
  assert.equal(receipt.promotesToImplementedInOracleOrQemu, false);
  assert.equal(receipt.summary.headlessProtocolContractVerifiedCount, 3);
  assert.equal(receipt.summary.interactiveCuttlefishGuiVerifiedCount, 0);
  assert.equal(receipt.summary.preservedRemainingPreHardwareGapCount, 3);
  assert.equal(receipt.summary.preservedPhysicalOnlyCount, 5);
});
