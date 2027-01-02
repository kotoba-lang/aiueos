import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";

import {
  buildSyntheticK11Snapshot,
  DEFAULT_K11_FRAMEWORK_MEIJI_EVIDENCE_REL,
  evaluateK11FrameworkMeijiChecks,
  K11_DEFAULT_REMOTE_NODE_BIN,
  K11_NEGATIVE_SELF_CHECK_COUNT,
  resolveK11RemoteNodeBin,
  runK11FrameworkMeijiVerifier,
  sealK11FrameworkMeijiPayload,
  verifyK11FrameworkMeijiReceipt,
  type K11FrameworkMeijiPayload,
  type K11FrameworkMeijiReceipt,
} from "./verify-cts-vts-k11-framework-meiji.mts";
import { CtsVtsWidenedDomainError } from "./verify-cts-vts-widened-domains.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");

function assertError(fn: () => unknown, code: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(
      err instanceof CtsVtsWidenedDomainError,
      `Expected CtsVtsWidenedDomainError, got ${String(err)}`,
    );
    assert.equal(err.code, code, err.message);
    return true;
  });
}

function stripCid(r: K11FrameworkMeijiReceipt): K11FrameworkMeijiPayload {
  const {
    receiptCid: _c,
    receiptCidType: _t,
    dagCborSha256: _s,
    dagCborByteLength: _l,
    ...rest
  } = r;
  return rest;
}

test("K11 dry-run passes 6 fail-closed self-checks, verifies CIDv1, and refuses shared 6520", () => {
  const dry = runK11FrameworkMeijiVerifier({ repoRoot: REPO_ROOT, mode: "dry-run" });
  assert.equal(dry.negativeSelfChecks.count, K11_NEGATIVE_SELF_CHECK_COUNT);
  assert.equal(dry.negativeSelfChecks.allPassed, true);
  assert.equal(dry.checks.length, 0);
  assert.equal(dry.shared6520Touched, false);
  assert.equal(dry.zeroRawScreenshotCommitted, true);
  assert.equal(dry.physicalScorePct, 0);
  assert.equal(dry.strictHardwareVerified, false);
  assert.equal(dry.devicePassCounted, false);
  assert.equal(dry.requiresOwnerPhysicalGate, true);
  assert.equal(verifyK11FrameworkMeijiReceipt(dry, { repoRoot: REPO_ROOT }).verified, true);

  assertError(
    () =>
      runK11FrameworkMeijiVerifier({
        repoRoot: REPO_ROOT,
        mode: "dry-run",
        serial: "127.0.0.1:6520",
      }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertError(
    () => verifyK11FrameworkMeijiReceipt(dry, { repoRoot: REPO_ROOT, requireLiveExecution: true }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("K11 evaluator honestly records pass when present and fail/not-run when Meiji L9 or Awai FS is absent", () => {
  const full = evaluateK11FrameworkMeijiChecks(buildSyntheticK11Snapshot());
  assert.equal(full.filter((c) => c.result === "pass").length, 12);
  assert.equal(full.filter((c) => c.result === "fail").length, 0);
  assert.equal(full.filter((c) => c.result === "not-run").length, 0);

  const rc147Like = buildSyntheticK11Snapshot();
  rc147Like.awaiHomeInstalled = false;
  rc147Like.awaiStoreInstalled = false;
  rc147Like.itonamiManimaniInstalled = false;
  rc147Like.awaiFsMountOrServiceCount = 0;
  const rc147Checks = evaluateK11FrameworkMeijiChecks(rc147Like);
  assert.equal(rc147Checks.filter((c) => c.result === "pass").length, 8);
  assert.equal(rc147Checks.filter((c) => c.result === "fail").length, 4);
  assert.equal(rc147Checks.find((c) => c.checkId === "k11-meiji-awai-home-package")?.result, "fail");
  assert.equal(rc147Checks.find((c) => c.checkId === "k11-meiji-awai-store-package")?.result, "fail");
  assert.equal(
    rc147Checks.find((c) => c.checkId === "k11-meiji-itonami-manimani-package")?.result,
    "fail",
  );
  assert.equal(rc147Checks.find((c) => c.checkId === "k11-awai-fs-wnfs-mount-boundary")?.result, "fail");

  const deniedMounts = buildSyntheticK11Snapshot();
  deniedMounts.mountsReadable = false;
  assert.equal(
    evaluateK11FrameworkMeijiChecks(deniedMounts).find(
      (c) => c.checkId === "k11-awai-fs-wnfs-mount-boundary",
    )?.result,
    "not-run",
  );
});

test("committed K11 live RC147 receipt verifies honestly and fails closed on every tamper class", () => {
  const raw = readFileSync(resolve(REPO_ROOT, DEFAULT_K11_FRAMEWORK_MEIJI_EVIDENCE_REL), "utf8");
  const receipt = JSON.parse(raw) as K11FrameworkMeijiReceipt;
  const v = verifyK11FrameworkMeijiReceipt(receipt, {
    repoRoot: REPO_ROOT,
    requireLiveExecution: true,
  });
  assert.equal(v.verified, true);
  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.status, "fail");
  assert.deepEqual(receipt.counts, { pass: 8, fail: 4, notRun: 0 });
  assert.equal(receipt.shared6520Touched, false);
  assert.equal(receipt.zeroRawScreenshotCommitted, true);
  assert.equal(receipt.targetIdentity?.serial, "127.0.0.1:6521");
  assert.match(receipt.screencapMeta?.sha256 ?? "", /^[0-9a-f]{64}$/);

  // Tamper: CID mismatch
  const badCid = structuredClone(receipt);
  badCid.counts = { pass: 12, fail: 0, notRun: 0 };
  assertError(
    () => verifyK11FrameworkMeijiReceipt(badCid, { repoRoot: REPO_ROOT }),
    "ERR_RECEIPT_CID_MISMATCH",
  );

  // Tamper: re-sealed with inflated count (12/0/0 pass)
  const inflatedPayload = stripCid(structuredClone(receipt));
  inflatedPayload.counts = { pass: 12, fail: 0, notRun: 0 };
  inflatedPayload.status = "pass";
  assertError(
    () => verifyK11FrameworkMeijiReceipt(sealK11FrameworkMeijiPayload(inflatedPayload), { repoRoot: REPO_ROOT }),
    "ERR_WIDENED_COUNT_INFLATION",
  );

  // Tamper: re-sealed with physicalScorePct = 1
  const promotedPayload = stripCid(structuredClone(receipt));
  (promotedPayload as { physicalScorePct: number }).physicalScorePct = 1;
  assertError(
    () => verifyK11FrameworkMeijiReceipt(sealK11FrameworkMeijiPayload(promotedPayload), { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // Tamper: re-sealed with zeroRawScreenshotCommitted = false
  const rawPngPayload = stripCid(structuredClone(receipt));
  (rawPngPayload as { zeroRawScreenshotCommitted: boolean }).zeroRawScreenshotCommitted = false;
  assertError(
    () => verifyK11FrameworkMeijiReceipt(sealK11FrameworkMeijiPayload(rawPngPayload), { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  assert.equal(K11_DEFAULT_REMOTE_NODE_BIN, "/home/gad/.local/bin/node");
  assert.equal(resolveK11RemoteNodeBin("gad@gad"), "/home/gad/.local/bin/node");
  assert.equal(resolveK11RemoteNodeBin("gad"), "/home/gad/.local/bin/node");
  assert.equal(resolveK11RemoteNodeBin("root@gad"), "/root/.local/bin/node");

  // Tamper: re-sealed claiming 6520 serial
  const on6520Payload = stripCid(structuredClone(receipt));
  on6520Payload.targetIdentity!.serial = "127.0.0.1:6520";
  assertError(
    () => verifyK11FrameworkMeijiReceipt(sealK11FrameworkMeijiPayload(on6520Payload), { repoRoot: REPO_ROOT }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
});
