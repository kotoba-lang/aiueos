import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const H = (c: string): string => c.repeat(64);
const SUMS = (hs: Record<string, string>): string =>
  Object.entries(hs).map(([f, h]) => `${h}  /dev/shm/x/${f}`).join("\n");

import {
  buildNotExecutedWidenedDomains,
  buildSyntheticWidenedSnapshot,
  CtsVtsWidenedDomainError,
  deriveWidenedDomainStatus,
  evaluateK5SyscallVfsInit,
  evaluateK6TrebleHal,
  evaluateK7SystemServer,
  evaluateK8AvbAbBoot,
  evaluateK9KeystoreDmabuf,
  evaluateWidenedDomains,
  parseGetpropDump,
  verifyWidenedDomainsSummary,
  assertWidenedHostAndSerial,
  assertWidenedTargetIdentity,
  parseReferenceImageProvenance,
  runCtsVtsWidenedDomains,
  runWidenedNegativeSelfChecks,
  sealCtsVtsWidenedPayload,
  verifyCtsVtsWidenedReceipt,
  DEFAULT_WIDENED_EVIDENCE_REL,
  LEGACY_WIDENED_EVIDENCE_REL,
  type CtsVtsWidenedReceipt,
  WIDENED_DEFAULT_SSH_HOST,
  WIDENED_DOMAIN_DEFINITIONS,
  WIDENED_DOMAIN_IDS,
} from "./verify-cts-vts-widened-domains.mts";

function result(checks: Array<{ checkId: string; result: string }>, id: string): string | undefined {
  return checks.find((c) => c.checkId === id)?.result;
}

test("widened domains are K5-K9 ranked by remaining gap bp, largest first", () => {
  assert.deepEqual([...WIDENED_DOMAIN_IDS], ["K5", "K6", "K7", "K8", "K9"]);
  const gaps = WIDENED_DOMAIN_DEFINITIONS.map((d) =>
    d.gapSurfaces.reduce((acc, g) => acc + g.remainingGapBp, 0),
  );
  assert.deepEqual(gaps, [110, 85, 70, 50, 40]);
  for (let i = 1; i < gaps.length; i += 1) assert.ok(gaps[i - 1] >= gaps[i]);
});

test("domain status: any fail is fail, no measured pass is not-run", () => {
  assert.equal(deriveWidenedDomainStatus({ pass: 3, fail: 0, notRun: 2 }), "pass");
  assert.equal(deriveWidenedDomainStatus({ pass: 3, fail: 1, notRun: 0 }), "fail");
  assert.equal(deriveWidenedDomainStatus({ pass: 0, fail: 0, notRun: 2 }), "not-run");
  assert.equal(deriveWidenedDomainStatus({ pass: 0, fail: 0, notRun: 0 }), "not-run");
});

test("getprop dump keeps only allowlisted keys", () => {
  const props = parseGetpropDump(
    "[ro.serialno]: [SECRETSERIAL]\n[ro.boot.slot_suffix]: [_b]\n[ro.crypto.type]: [file]\n",
  );
  assert.equal(props["ro.boot.slot_suffix"], "_b");
  assert.equal(props["ro.crypto.type"], "file");
  assert.equal(Object.hasOwn(props, "ro.serialno"), false);
  assert.equal(JSON.stringify(props).includes("SECRETSERIAL"), false);
});

test("synthetic reference passes every measured check", () => {
  const summary = evaluateWidenedDomains(buildSyntheticWidenedSnapshot());
  assert.equal(summary.passedDomainCount, 5);
  assert.deepEqual(summary.checkCounts, { pass: 34, fail: 0, notRun: 4 });
  assert.equal(summary.coveredRemainingGapBp, 355);
  verifyWidenedDomainsSummary(summary);
});

test("K5 fails on non-GKI kernel, rw root and missing hidepid", () => {
  const s = buildSyntheticWidenedSnapshot();
  s.unameRelease = "6.1.0-generic";
  s.mountsRaw = "proc /proc proc rw 0 0\n/dev/root / ext4 rw 0 0\n";
  const checks = evaluateK5SyscallVfsInit(s);
  assert.equal(result(checks, "k5-gki-kmi-release"), "fail");
  assert.equal(result(checks, "k5-root-erofs-ro"), "fail");
  assert.equal(result(checks, "k5-proc-hidepid"), "fail");
  assert.equal(result(checks, "k5-data-nosuid-nodev"), "fail");
});

test("K5 sysctls unreadable by the shell are not-run, not pass or fail", () => {
  const s = buildSyntheticWidenedSnapshot();
  s.mmapMinAddrRaw = "";
  s.randomizeVaSpaceRaw = "";
  s.kptrRestrictRaw = "";
  const checks = evaluateK5SyscallVfsInit(s);
  for (const id of ["k5-mmap-min-addr", "k5-aslr-full", "k5-kptr-restrict"]) {
    assert.equal(result(checks, id), "not-run");
  }
  s.mmapMinAddrRaw = "4096";
  assert.equal(result(evaluateK5SyscallVfsInit(s), "k5-mmap-min-addr"), "fail");
});

test("K6 fails when VINTF target level is too old or HALs are missing", () => {
  const s = buildSyntheticWidenedSnapshot();
  s.vendorVintfManifestRaw = '<manifest version="8.0" type="device" target-level="7">';
  s.serviceListRaw = "Found 0 services:\n";
  const checks = evaluateK6TrebleHal(s);
  assert.equal(result(checks, "k6-vintf-device-manifest-target-level"), "fail");
  assert.equal(result(checks, "k6-framework-matrix-for-target-level"), "fail");
  assert.equal(result(checks, "k6-aidl-hal-instance-count"), "fail");
  assert.equal(result(checks, "k6-graphics-composer-audio-hal"), "fail");
});

test("K7 LineageOS SDK checks are not-run on AOSP and measured when present", () => {
  const s = buildSyntheticWidenedSnapshot();
  let checks = evaluateK7SystemServer(s);
  assert.equal(result(checks, "k7-lineage-sdk-version"), "not-run");
  assert.equal(result(checks, "k7-lineage-platform-packages"), "not-run");
  s.props["ro.lineage.version"] = "24.0-20261218-UNOFFICIAL-x86_64";
  s.lineagePackagesCount = 3;
  checks = evaluateK7SystemServer(s);
  assert.equal(result(checks, "k7-lineage-sdk-version"), "pass");
  assert.equal(result(checks, "k7-lineage-platform-packages"), "pass");
});

test("K8 records dm-verity disabled as a measured fail and locked boot as not-run", () => {
  const s = buildSyntheticWidenedSnapshot();
  s.props["ro.boot.veritymode"] = "disabled";
  const checks = evaluateK8AvbAbBoot(s);
  assert.equal(result(checks, "k8-dm-verity-enforcing"), "fail");
  assert.equal(result(checks, "k8-locked-green-boot"), "not-run");
  assert.equal(result(checks, "k8-verified-boot-state-consistency"), "pass");
  s.props["ro.boot.flash.locked"] = "1";
  assert.equal(result(evaluateK8AvbAbBoot(s), "k8-verified-boot-state-consistency"), "fail");
});

test("K9 fails without KeyMint, FBE or DMA-BUF heap; TEE custody stays not-run", () => {
  const s = buildSyntheticWidenedSnapshot();
  s.serviceListRaw = "Found 0 services:\n";
  s.props["ro.crypto.type"] = "block";
  s.dmaHeapDirRaw = "";
  const checks = evaluateK9KeystoreDmabuf(s);
  assert.equal(result(checks, "k9-keystore2-keymint-stack"), "fail");
  assert.equal(result(checks, "k9-file-based-encryption"), "fail");
  assert.equal(result(checks, "k9-dmabuf-system-heap"), "fail");
  assert.equal(result(checks, "k9-hardware-tee-key-custody"), "not-run");
});

test("verifier rejects counting not-run checks, missing reasons and dry-run checks", () => {
  const inflate = evaluateWidenedDomains(buildSyntheticWidenedSnapshot());
  inflate.checkCounts.pass += 1;
  assert.throws(() => verifyWidenedDomainsSummary(inflate), (e: unknown) =>
    e instanceof CtsVtsWidenedDomainError && e.code === "ERR_WIDENED_COUNT_INFLATION");

  const noReason = evaluateWidenedDomains(buildSyntheticWidenedSnapshot());
  noReason.domains[2].checks.find((c) => c.result === "not-run")!.reason = null;
  assert.throws(() => verifyWidenedDomainsSummary(noReason), (e: unknown) =>
    e instanceof CtsVtsWidenedDomainError && e.code === "ERR_WIDENED_NOT_RUN_WITHOUT_REASON");

  const dry = buildNotExecutedWidenedDomains();
  verifyWidenedDomainsSummary(dry);
  assert.equal(dry.notRunDomainCount, 5);
  dry.domains[0].checks = evaluateK5SyscallVfsInit(buildSyntheticWidenedSnapshot());
  assert.throws(() => verifyWidenedDomainsSummary(dry), (e: unknown) =>
    e instanceof CtsVtsWidenedDomainError && e.code === "ERR_WIDENED_COUNT_INFLATION");
});

test("receipt guard refuses physical serials, root shells and non-17 releases", () => {
  assert.equal(WIDENED_DEFAULT_SSH_HOST, "gad@gad");
  assertWidenedHostAndSerial("gad@gad", "127.0.0.1:6521");
  assertWidenedHostAndSerial("gad", "127.0.0.1:6521");
  for (const badHost of ["-oProxyCommand=id", "gad;id", "gad@gad id", "awai-vm-linux", "comet-7735hs"]) {
    assert.throws(() => assertWidenedHostAndSerial(badHost, "127.0.0.1:6521"), (e: unknown) =>
      e instanceof CtsVtsWidenedDomainError && e.code === "ERR_FORBIDDEN_PHYSICAL_HOST");
  }
  assert.throws(() => assertWidenedHostAndSerial("gad", "adb-XYZ._adb-tls-connect._tcp"), (e: unknown) =>
    e instanceof CtsVtsWidenedDomainError && e.code === "ERR_FORBIDDEN_ADB_SERIAL");
  assert.throws(() => assertWidenedHostAndSerial("comet-7735hs", "127.0.0.1:6521"), (e: unknown) =>
    e instanceof CtsVtsWidenedDomainError && e.code === "ERR_FORBIDDEN_PHYSICAL_HOST");
  const id = {
    sshHost: "gad",
    serial: "127.0.0.1:6521",
    productDevice: "vsoc_x86_64_only",
    buildRelease: "17",
    buildFingerprint: "x",
    cpuAbi: "x86_64",
    shellSecurityContext: "u:r:shell:s0",
    adbdRoot: false,
    verityMode: "enforcing",
  };
  assertWidenedTargetIdentity(id);
  assertWidenedTargetIdentity({ ...id, productDevice: "vsoc_x86_64" });
  assert.throws(() => assertWidenedTargetIdentity({ ...id, productDevice: "lineage_generic_x86_64" }));
  assert.throws(() => assertWidenedTargetIdentity({ ...id, productDevice: "mq" }));
  assert.throws(() => assertWidenedTargetIdentity({ ...id, shellSecurityContext: "u:r:su:s0", adbdRoot: true }));
  assert.throws(() => assertWidenedTargetIdentity({ ...id, buildRelease: "16" }));
});

test("reference image provenance: vbmeta may change in assembly, system images may not", () => {
  const fetched = {
    "boot.img": H("a"), "init_boot.img": H("b"), "vendor_boot.img": H("c"),
    "vbmeta.img": H("d"), "vbmeta_system.img": H("e"), "super.img": H("f"),
  };
  const cfg = '{"build_id" : "17174557", "build_target" : "aosp_cf_x86_64_only_phone-userdebug"}';
  const ok = parseReferenceImageProvenance(SUMS(fetched), SUMS({ ...fetched, "vbmeta.img": H("1") }), cfg);
  assert.deepEqual(ok.changedByAssembly, ["vbmeta.img"]);
  assert.equal(ok.buildId, "17174557");
  assert.throws(
    () => parseReferenceImageProvenance(SUMS(fetched), SUMS({ ...fetched, "super.img": H("2") }), cfg),
    (e: unknown) => e instanceof CtsVtsWidenedDomainError && e.code === "ERR_REFERENCE_IMAGE_MODIFIED",
  );
});

test("dry-run receipt seals 8 self-checks and counts nothing", () => {
  assert.equal(runWidenedNegativeSelfChecks().length, 8);
  const r = runCtsVtsWidenedDomains({ repoRoot: REPO_ROOT, mode: "dry-run" });
  assert.deepEqual(r.widenedDomains.checkCounts, { pass: 0, fail: 0, notRun: 0 });
  assert.equal(r.widenedDomains.notRunDomainCount, 5);
  assert.equal(runCtsVtsWidenedDomains({ repoRoot: REPO_ROOT, mode: "dry-run" }).receiptCid, r.receiptCid);
  verifyCtsVtsWidenedReceipt(r, { repoRoot: REPO_ROOT });
  assert.throws(() => verifyCtsVtsWidenedReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true }));
});

test("committed live widened receipt verifies and rejects tampering", () => {
  const raw = readFileSync(resolve(REPO_ROOT, DEFAULT_WIDENED_EVIDENCE_REL), "utf8");
  const r = JSON.parse(raw) as CtsVtsWidenedReceipt;
  const v = verifyCtsVtsWidenedReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.equal(r.mode, "live-gad-cuttlefish");
  assert.equal(r.targetIdentity?.productDevice, "vsoc_x86_64");
  assert.deepEqual(r.widenedDomains.checkCounts, { pass: 33, fail: 0, notRun: 5 });
  assert.equal(
    r.widenedDomains.domains.find((d) => d.domainId === "K7")?.checks.filter((c) => c.checkId.startsWith("k7-lineage-") && c.result === "pass").length,
    2,
  );
  assert.equal(r.physicalScorePct, 0);
  assert.equal(r.devicePassCounted, false);
  assert.equal(r.requiresOwnerPhysicalGate, true);
  assert.equal(r.targetIdentity!.shellSecurityContext, "u:r:shell:s0");
  assert.equal(r.targetIdentity!.adbdRoot, false);
  assert.equal(r.referenceImage!.systemImagesUnchangedFromFetch, true);
  assert.deepEqual(v.verifiedLineage24SurfaceIds, r.widenedDomains.verifiedLineage24SurfaceIds);

  const legacy = JSON.parse(readFileSync(resolve(REPO_ROOT, LEGACY_WIDENED_EVIDENCE_REL), "utf8")) as CtsVtsWidenedReceipt;
  verifyCtsVtsWidenedReceipt(legacy, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.deepEqual(legacy.widenedDomains.checkCounts, { pass: 31, fail: 0, notRun: 7 });

  const bumped = JSON.parse(raw) as CtsVtsWidenedReceipt;
  bumped.widenedDomains.checkCounts.pass += 1;
  assert.throws(() => verifyCtsVtsWidenedReceipt(bumped, { repoRoot: REPO_ROOT }));

  // Re-sealing a relabelled check still fails: counts are recomputed from checks.
  const { receiptCid: _c, receiptCidType: _t, dagCborSha256: _s, dagCborByteLength: _l, ...payload } =
    JSON.parse(raw) as CtsVtsWidenedReceipt;
  const nr = payload.widenedDomains.domains[0].checks.find((c) => c.result === "not-run");
  if (nr) {
    nr.result = "pass";
    nr.reason = null;
    const resealed = sealCtsVtsWidenedPayload(payload);
    assert.throws(
      () => verifyCtsVtsWidenedReceipt(resealed, { repoRoot: REPO_ROOT }),
      (e: unknown) => e instanceof CtsVtsWidenedDomainError && e.code === "ERR_WIDENED_COUNT_INFLATION",
    );
  }
});
