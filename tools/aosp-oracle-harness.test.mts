import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import test from "node:test";

import {
  buildApkSigningBlockV2,
  buildAvbVbmetaHeader,
  buildBinderParcelHeader,
  buildDexBuffer,
  computeDagCborCidV1,
  ERRNO_EACCES,
  ERRNO_ENOSYS,
  ERRNO_EPERM,
  evaluateBinderAndGrantSecurity,
  evaluateGkiSyscallGate,
  HarnessGuardError,
  parseCliArgs,
  parseGadProbeStdout,
  PROT_EXEC,
  PROT_READ,
  PROT_WRITE,
  runGoldenDifferentialVectors,
  runOracleHarness,
  selectActiveBootSlot,
  verifyApkSigningBlockV2,
  verifyAvbVbmetaHeader,
  verifyDexHeader,
} from "./aosp-oracle-harness.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const HARNESS_PATH = resolve(REPO_ROOT, "tools/aosp-oracle-harness.mts");

test("validate-only executes zero SSH probes and produces reproducible CIDv1 receipt across runs", () => {
  let probeCalled = false;
  const run1 = runOracleHarness(["--mode", "validate-only"], {
    repoRoot: REPO_ROOT,
    probeGadFn: () => {
      probeCalled = true;
      throw new Error("probeGadFn must not be called in validate-only mode");
    },
  });
  const run2 = runOracleHarness(["--mode", "validate-only"], {
    repoRoot: REPO_ROOT,
    probeGadFn: () => {
      probeCalled = true;
      throw new Error("probeGadFn must not be called in validate-only mode");
    },
  });

  assert.equal(probeCalled, false);
  assert.equal(run1.receiptCidType, ":cid/compat-oracle-receipt");
  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.payload.gadOracle.probeExecuted, false);
  assert.equal(run1.payload.gadOracle.oracleStatus, "dry-run-not-probed");
  assert.equal(run1.payload.gadOracle.cuttlefishOnline, false);
  assert.equal(run1.payload.gadOracle.devicePassCounted, false);
  assert.equal(run1.payload.goldenVectors.allPassed, true);
  assert.equal(run1.payload.goldenVectors.familyCount, 6);
  assert.equal(run1.payload.profileCharter.passed, true);
});

test("DAG-CBOR CIDv1 canonical key ordering is invariant to JS object key insertion order", () => {
  const a = computeDagCborCidV1({ zeta: 1, alpha: 2, beta: { y: true, a: false } });
  const b = computeDagCborCidV1({ beta: { a: false, y: true }, alpha: 2, zeta: 1 });
  assert.equal(a.cid, b.cid);
  assert.equal(a.sha256Hex, b.sha256Hex);
  assert.match(a.cid, /^bafyrei[a-z2-7]{52}$/);
});

test("fail-closed negative CLI guards reject prohibited flags and unknown modes", () => {
  const negativeCases: Array<{ args: string[]; expectedCode: string }> = [
    { args: ["--mode", "execute-unvalidated"], expectedCode: "ERR_UNKNOWN_MODE" },
    { args: ["--mode", "validate-only", "--vm-kind", "awai-vm-linux"], expectedCode: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--mode", "validate-only", "--linux-vm"], expectedCode: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--mode", "validate-only", "--allow-otehon-fallback"], expectedCode: "ERR_OTEHON_RUNTIME_FALLBACK" },
    { args: ["--mode", "validate-only", "--count-qemu-as-cts"], expectedCode: "ERR_QEMU_CONFLATED_WITH_CTS" },
    { args: ["--mode", "validate-only", "--no-receipt"], expectedCode: "ERR_RECEIPT_REQUIRED" },
  ];

  for (const tc of negativeCases) {
    assert.throws(
      () => parseCliArgs(tc.args),
      (err: unknown) => {
        assert.ok(err instanceof HarnessGuardError);
        assert.equal(err.code, tc.expectedCode);
        return true;
      },
      `expected ${tc.expectedCode} for args ${tc.args.join(" ")}`,
    );
  }
});

test("CLI subprocess rejects prohibited flags with non-zero exit and structured JSON error", () => {
  const cliRejections: Array<{ args: string[]; code: string }> = [
    { args: ["--mode", "bogus"], code: "ERR_UNKNOWN_MODE" },
    { args: ["--vm-kind", "awai-vm-linux"], code: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--allow-otehon-fallback"], code: "ERR_OTEHON_RUNTIME_FALLBACK" },
    { args: ["--count-qemu-as-cts"], code: "ERR_QEMU_CONFLATED_WITH_CTS" },
    { args: ["--no-receipt"], code: "ERR_RECEIPT_REQUIRED" },
  ];

  for (const tc of cliRejections) {
    let failed = false;
    try {
      execFileSync(process.execPath, ["--experimental-strip-types", HARNESS_PATH, ...tc.args], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err: unknown) {
      failed = true;
      const e = err as { status: number; stderr: string };
      assert.equal(e.status, 2);
      const parsed = JSON.parse(e.stderr.trim()) as { ok: boolean; errorCode: string };
      assert.equal(parsed.ok, false);
      assert.equal(parsed.errorCode, tc.code);
    }
    assert.equal(failed, true, `CLI must exit non-zero for ${tc.args.join(" ")}`);
  }
});

test("gad probe parser records offline-unverified when KVM is ready but no Cuttlefish is booted", () => {
  const parsed = parseGadProbeStdout(
    ["kvm_rw=true", "cf_proc=false", "adb_online_count=0"].join("\n"),
  );
  assert.equal(parsed.kvmReady, true);
  assert.equal(parsed.cuttlefishOnline, false);
  assert.equal(parsed.oracleStatus, "offline-unverified");
  assert.equal(parsed.devicePassCounted, false);
  assert.equal(parsed.ctsScoreCounted, false);
  assert.equal(parsed.props, null);
});

test("gad probe parser records online-observed with sanitized props and never counts as CTS/device pass", () => {
  const parsed = parseGadProbeStdout(
    [
      "kvm_rw=true",
      "cf_proc=true",
      "adb_online_count=1",
      "prop_release=17",
      "prop_sdk=37",
      "prop_codename=REL",
      "prop_abi=x86_64",
      "prop_avb=1.4",
      "prop_slot=_b",
      "prop_hardware=generic",
      "prop_enforce=Enforcing",
      "prop_service_lines=293",
      "prop_service_count=292",
    ].join("\n"),
  );
  assert.equal(parsed.kvmReady, true);
  assert.equal(parsed.cuttlefishOnline, true);
  assert.equal(parsed.oracleStatus, "online-observed");
  assert.equal(parsed.devicePassCounted, false);
  assert.equal(parsed.ctsScoreCounted, false);
  assert.deepEqual(parsed.props, {
    release: "17",
    sdk: "37",
    codename: "REL",
    cpuAbi: "x86_64",
    avbVersion: "1.4",
    slotSuffix: "_b",
    hardware: "generic",
    selinuxEnforce: "Enforcing",
    serviceListLines: 293,
    serviceCount: 292,
  });
});

test("Golden Vector Family 1: AVB 2.0 vbmeta positive and negative contracts", () => {
  const good = buildAvbVbmetaHeader({
    magic: "AVB0",
    majorVersion: 1,
    minorVersion: 4,
    authBlockSize: 512n,
    auxBlockSize: 512n,
    algorithmType: 2,
    rollbackIndex: 100n,
    flags: 0,
    rollbackIndexLocation: 0,
  });
  assert.deepEqual(verifyAvbVbmetaHeader(good, 100n), { ok: true, rollbackIndex: 100n });

  const downgrade = buildAvbVbmetaHeader({
    magic: "AVB0",
    majorVersion: 1,
    minorVersion: 4,
    authBlockSize: 512n,
    auxBlockSize: 512n,
    algorithmType: 2,
    rollbackIndex: 99n,
    flags: 0,
    rollbackIndexLocation: 0,
  });
  const downgradeRes = verifyAvbVbmetaHeader(downgrade, 100n);
  assert.equal(downgradeRes.ok, false);
  if (!downgradeRes.ok) assert.equal(downgradeRes.errorCode, "ERR_AVB_ROLLBACK_DOWNGRADE");

  const disabled = buildAvbVbmetaHeader({
    magic: "AVB0",
    majorVersion: 1,
    minorVersion: 4,
    authBlockSize: 512n,
    auxBlockSize: 512n,
    algorithmType: 2,
    rollbackIndex: 100n,
    flags: 2,
    rollbackIndexLocation: 0,
  });
  const disabledRes = verifyAvbVbmetaHeader(disabled, 100n);
  assert.equal(disabledRes.ok, false);
  if (!disabledRes.ok) assert.equal(disabledRes.errorCode, "ERR_AVB_VERIFICATION_DISABLED");
});

test("Golden Vector Family 2: A/B boot_control selection and fallback when tries_remaining == 0", () => {
  const active = selectActiveBootSlot([
    { slot: "_a", priority: 15, triesRemaining: 3, successfulBoot: false, verityCorrupted: false },
    { slot: "_b", priority: 14, triesRemaining: 0, successfulBoot: true, verityCorrupted: false },
  ]);
  assert.deepEqual(active, { ok: true, selectedSlot: "_a", fallbackTriggered: false });

  const fallback = selectActiveBootSlot([
    { slot: "_a", priority: 15, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
    { slot: "_b", priority: 14, triesRemaining: 0, successfulBoot: true, verityCorrupted: false },
  ]);
  assert.deepEqual(fallback, { ok: true, selectedSlot: "_b", fallbackTriggered: true });

  const unbootable = selectActiveBootSlot([
    { slot: "_a", priority: 15, triesRemaining: 0, successfulBoot: false, verityCorrupted: false },
    { slot: "_b", priority: 14, triesRemaining: 5, successfulBoot: true, verityCorrupted: true },
  ]);
  assert.equal(unbootable.ok, false);
  if (!unbootable.ok) assert.equal(unbootable.errorCode, "ERR_NO_BOOTABLE_SLOT");
});

test("Golden Vector Family 3: Linux/GKI dual-ISA syscall W^X (-EACCES) and capability gating", () => {
  const caps = new Set(["mem/anon-map", "mem/protect"]);
  assert.equal(
    evaluateGkiSyscallGate({ isa: "aarch64", syscallNr: 222, prot: PROT_READ | PROT_WRITE, grantedCaps: caps }).ok,
    true,
  );
  const wxX86 = evaluateGkiSyscallGate({
    isa: "x86_64",
    syscallNr: 9,
    prot: PROT_WRITE | PROT_EXEC,
    grantedCaps: caps,
  });
  assert.equal(wxX86.ok, false);
  assert.equal(wxX86.retval, ERRNO_EACCES);

  const wxArm = evaluateGkiSyscallGate({
    isa: "aarch64",
    syscallNr: 226,
    prot: PROT_WRITE | PROT_EXEC,
    grantedCaps: caps,
  });
  assert.equal(wxArm.ok, false);
  assert.equal(wxArm.retval, ERRNO_EACCES);

  const eperm = evaluateGkiSyscallGate({ isa: "x86_64", syscallNr: 165, grantedCaps: caps });
  assert.equal(eperm.ok, false);
  assert.equal(eperm.retval, ERRNO_EPERM);

  const enosys = evaluateGkiSyscallGate({ isa: "aarch64", syscallNr: 9999, grantedCaps: caps });
  assert.equal(enosys.ok, false);
  assert.equal(enosys.retval, ERRNO_ENOSYS);
});

test("Golden Vector Family 4: Binder Parcel + SELinux->kotoba.grant default-deny & Credential Card refusal", () => {
  const parcel = buildBinderParcelHeader("android.os.IServiceManager");
  const se = new Set(["service/check", "service/add", "credential-card/export-private-key"]);
  const gr = new Set(["service/check", "credential-card/export-private-key"]);

  assert.equal(
    evaluateBinderAndGrantSecurity({
      parcelBytes: parcel,
      expectedInterfaceToken: "android.os.IServiceManager",
      action: "service/check",
      selinuxAllowed: se,
      kotobaGrantAllowed: gr,
    }).ok,
    true,
  );

  const deniedByGrant = evaluateBinderAndGrantSecurity({
    parcelBytes: parcel,
    expectedInterfaceToken: "android.os.IServiceManager",
    action: "service/add",
    selinuxAllowed: se,
    kotobaGrantAllowed: gr,
  });
  assert.equal(deniedByGrant.ok, false);
  assert.equal(deniedByGrant.errorCode, "ERR_GRANT_DEFAULT_DENY");

  const deniedKeyExport = evaluateBinderAndGrantSecurity({
    parcelBytes: parcel,
    expectedInterfaceToken: "android.os.IServiceManager",
    action: "credential-card/export-private-key",
    selinuxAllowed: se,
    kotobaGrantAllowed: gr,
  });
  assert.equal(deniedKeyExport.ok, false);
  assert.equal(deniedKeyExport.errorCode, "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN");

  const badToken = evaluateBinderAndGrantSecurity({
    parcelBytes: parcel,
    expectedInterfaceToken: "network.awai.WrongToken",
    action: "service/check",
    selinuxAllowed: se,
    kotobaGrantAllowed: gr,
  });
  assert.equal(badToken.ok, false);
  assert.equal(badToken.errorCode, "ERR_BINDER_TOKEN_MISMATCH");
});

test("Golden Vector Family 5: APK Signing Block v2 framing validation and tamper refusal", () => {
  const payload = Buffer.from("v2-signer-bytes", "utf8");
  const sha = createHash("sha256").update(payload).digest("hex");
  const valid = buildApkSigningBlockV2(payload);
  assert.equal(verifyApkSigningBlockV2(valid, sha).ok, true);

  const badMagic = buildApkSigningBlockV2(payload, { magic: "APK Sig Block 00" });
  const rMagic = verifyApkSigningBlockV2(badMagic, sha);
  assert.equal(rMagic.ok, false);
  if (!rMagic.ok) assert.equal(rMagic.errorCode, "ERR_APK_SIG_BLOCK_INVALID_MAGIC");

  const badSize = buildApkSigningBlockV2(payload, { endSizeDelta: 16n });
  const rSize = verifyApkSigningBlockV2(badSize, sha);
  assert.equal(rSize.ok, false);
  if (!rSize.ok) assert.equal(rSize.errorCode, "ERR_APK_SIG_BLOCK_SIZE_MISMATCH");

  const tampered = new Uint8Array(valid);
  tampered[21] ^= 0x55;
  const rTamper = verifyApkSigningBlockV2(tampered, sha);
  assert.equal(rTamper.ok, false);
  if (!rTamper.ok) assert.equal(rTamper.errorCode, "ERR_APK_SIG_BLOCK_DIGEST_MISMATCH");
});

test("Golden Vector Family 6: DEX header (035/039/041), file_size, Adler-32 and corrupt magic refusal", () => {
  for (const ver of ["035", "039", "041"]) {
    const dex = buildDexBuffer(`dex\n${ver}\0`, Buffer.from(`body-${ver}`, "utf8"));
    const res = verifyDexHeader(dex);
    assert.equal(res.ok, true);
    if (res.ok) assert.equal(res.magicVersion, ver);
  }

  const badMagic = buildDexBuffer("dey\n035\0");
  const rBadMagic = verifyDexHeader(badMagic);
  assert.equal(rBadMagic.ok, false);
  if (!rBadMagic.ok) assert.equal(rBadMagic.errorCode, "ERR_DEX_INVALID_MAGIC");

  const badChecksum = buildDexBuffer("dex\n041\0", Buffer.from("checksum-test", "utf8"));
  badChecksum[112] ^= 0x80;
  const rBadChecksum = verifyDexHeader(badChecksum);
  assert.equal(rBadChecksum.ok, false);
  if (!rBadChecksum.ok) assert.equal(rBadChecksum.errorCode, "ERR_DEX_ADLER32_MISMATCH");
});

test("Full golden differential vector suite passes all 6 families", () => {
  const families = runGoldenDifferentialVectors();
  assert.equal(families.length, 6);
  for (const family of families) {
    assert.equal(family.passed, true, `family ${family.familyId} must pass`);
    assert.ok(family.cases.some((c) => c.kind === "positive"));
    assert.ok(family.cases.some((c) => c.kind === "negative"));
  }
});
