import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";

import {
  buildSyntheticK10Snapshot,
  DEFAULT_K10_CDD_EVIDENCE_REL,
  evaluateK10CddChecks,
  K10_CORE_APEX_MODULES,
  K10_NEGATIVE_SELF_CHECK_COUNT,
  runK10CddPlatformVerifier,
  sealK10CddPayload,
  verifyK10CddReceipt,
  type K10CddPayload,
  type K10CddReceipt,
} from "./verify-cts-vts-k10-cdd-platform.mts";
import { CtsVtsWidenedDomainError } from "./verify-cts-vts-widened-domains.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");

function assertError(fn: () => unknown, code: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof CtsVtsWidenedDomainError, `Expected CtsVtsWidenedDomainError, got ${String(err)}`);
    assert.equal(err.code, code, err.message);
    return true;
  });
}

function stripCid(r: K10CddReceipt): K10CddPayload {
  const { receiptCid: _c, receiptCidType: _t, dagCborSha256: _s, dagCborByteLength: _l, ...rest } = r;
  return rest;
}

test("K10 dry-run passes 6 fail-closed self-checks, verifies CIDv1, and refuses shared 6520", () => {
  const dry = runK10CddPlatformVerifier({ repoRoot: REPO_ROOT, mode: "dry-run" });
  assert.equal(dry.negativeSelfChecks.count, K10_NEGATIVE_SELF_CHECK_COUNT);
  assert.equal(dry.negativeSelfChecks.allPassed, true);
  assert.equal(dry.checks.length, 0);
  assert.equal(dry.shared6520Touched, false);
  assert.equal(dry.physicalScorePct, 0);
  assert.equal(dry.strictHardwareVerified, false);
  assert.equal(dry.devicePassCounted, false);
  assert.equal(dry.requiresOwnerPhysicalGate, true);
  assert.equal(verifyK10CddReceipt(dry, { repoRoot: REPO_ROOT }).verified, true);

  assertError(
    () => runK10CddPlatformVerifier({ repoRoot: REPO_ROOT, mode: "dry-run", serial: "127.0.0.1:6520" }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
  assertError(
    () => verifyK10CddReceipt(dry, { repoRoot: REPO_ROOT, requireLiveExecution: true }),
    "ERR_LIVE_EXECUTION_REQUIRED",
  );
});

test("K10 evaluator rejects wrong ABI64, missing APEX, missing codecs, and seccomp=0 on system_server", () => {
  const good = evaluateK10CddChecks(buildSyntheticK10Snapshot());
  assert.equal(good.filter((c) => c.result === "pass").length, 9);
  assert.equal(good.filter((c) => c.result === "fail").length, 0);
  assert.equal(good.filter((c) => c.result === "not-run").length, 1);

  const badAbi = buildSyntheticK10Snapshot();
  badAbi.cpuAbiList64 = "armeabi-v7a";
  assert.equal(evaluateK10CddChecks(badAbi).find((c) => c.checkId === "k10-cdd-abi64-x86-64")?.result, "fail");

  const badApex = buildSyntheticK10Snapshot();
  badApex.apexDirChecksRaw = K10_CORE_APEX_MODULES.slice(0, 5).map((m) => `OK:${m}`).join("\n");
  assert.equal(evaluateK10CddChecks(badApex).find((c) => c.checkId === "k10-cdd-core-apex-mounted")?.result, "fail");

  const badSeccomp = buildSyntheticK10Snapshot();
  badSeccomp.systemServerStatusRaw = "Name:\tsystem_server\nSeccomp:\t0\nSeccomp_filters:\t0\n";
  assert.equal(
    evaluateK10CddChecks(badSeccomp).find((c) => c.checkId === "k10-cdd-zygote-child-seccomp-bpf")?.result,
    "fail",
  );

  const deniedSeccomp = buildSyntheticK10Snapshot();
  deniedSeccomp.systemUiStatusRaw = "cat: /proc/2928/status: Permission denied";
  assert.equal(
    evaluateK10CddChecks(deniedSeccomp).find((c) => c.checkId === "k10-cdd-zygote-child-seccomp-bpf")?.result,
    "not-run",
  );
});

test("committed K10 live RC147 receipt verifies cleanly and fails closed on every tamper class", () => {
  const raw = readFileSync(resolve(REPO_ROOT, DEFAULT_K10_CDD_EVIDENCE_REL), "utf8");
  const receipt = JSON.parse(raw) as K10CddReceipt;
  const v = verifyK10CddReceipt(receipt, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.equal(v.verified, true);
  assert.equal(receipt.mode, "live-gad-cuttlefish");
  assert.equal(receipt.status, "pass");
  assert.deepEqual(receipt.counts, { pass: 9, fail: 0, notRun: 1 });
  assert.equal(receipt.shared6520Touched, false);
  assert.equal(receipt.targetIdentity?.serial, "127.0.0.1:6521");
  assert.equal(
    receipt.checks.find((c) => c.checkId === "k10-cdd-hardware-strongbox-keymaster")?.result,
    "not-run",
  );

  // Tamper: CID mismatch
  const badCid = structuredClone(receipt);
  badCid.counts = { pass: 10, fail: 0, notRun: 0 };
  assertError(() => verifyK10CddReceipt(badCid, { repoRoot: REPO_ROOT }), "ERR_RECEIPT_CID_MISMATCH");

  // Tamper: re-sealed with inflated count (10/0/0)
  const inflatedPayload = stripCid(structuredClone(receipt));
  inflatedPayload.counts = { pass: 10, fail: 0, notRun: 0 };
  assertError(
    () => verifyK10CddReceipt(sealK10CddPayload(inflatedPayload), { repoRoot: REPO_ROOT }),
    "ERR_WIDENED_COUNT_INFLATION",
  );

  // Tamper: re-sealed with physicalScorePct = 1
  const promotedPayload = stripCid(structuredClone(receipt));
  (promotedPayload as { physicalScorePct: number }).physicalScorePct = 1;
  assertError(
    () => verifyK10CddReceipt(sealK10CddPayload(promotedPayload), { repoRoot: REPO_ROOT }),
    "ERR_PHYSICAL_GATE_VIOLATION",
  );

  // Tamper: re-sealed claiming 6520 serial
  const on6520Payload = stripCid(structuredClone(receipt));
  on6520Payload.targetIdentity!.serial = "127.0.0.1:6520";
  assertError(
    () => verifyK10CddReceipt(sealK10CddPayload(on6520Payload), { repoRoot: REPO_ROOT }),
    "ERR_FORBIDDEN_ADB_SERIAL",
  );
});
