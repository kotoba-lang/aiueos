import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";

import {
  AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT,
  AIUEOS_SUBJECT_RECEIPT_SCHEMA,
  AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2,
  AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3,
  AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4,
  AIUEOS_SUBJECT_V3_NEGATIVE_SELF_CHECK_COUNT,
  AIUEOS_SUBJECT_V4_NEGATIVE_SELF_CHECK_COUNT,
  DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL,
  DEFAULT_AIUEOS_SUBJECT_V3_EVIDENCE_REL,
  DEFAULT_AIUEOS_SUBJECT_V4_EVIDENCE_REL,
  DUAL_ISA_V4_EXPECTED_LIVE_CHECKS,
  DUAL_ISA_V4_EXPECTED_MUTANTS,
  DUAL_ISA_V4_EXPECTED_UNIT_TESTS,
  DUAL_ISA_V4_KOTOBA_MAIN_COMMIT,
  DUAL_ISA_V4_PINNED_AMU_REVISION,
  LEGACY_AIUEOS_SUBJECT_EVIDENCE_REL,
  evaluateAiueosSubject,
  evaluateKernelElfChecks,
  evaluateKernelLayerChecks,
  gateKCheckInventory,
  observeKernelPolicy,
  runAiueosSubject,
  runAiueosSubjectNegativeSelfChecks,
  sealAiueosSubjectPayload,
  verifyAiueosSubjectReceipt,
  type AiueosSubjectReceipt,
} from "./verify-cts-vts-aiueos-subject.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");

function committed(): AiueosSubjectReceipt {
  return JSON.parse(readFileSync(resolve(REPO_ROOT, DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL), "utf8")) as AiueosSubjectReceipt;
}

function legacyCommitted(): AiueosSubjectReceipt {
  return JSON.parse(readFileSync(resolve(REPO_ROOT, LEGACY_AIUEOS_SUBJECT_EVIDENCE_REL), "utf8")) as AiueosSubjectReceipt;
}

function elf(flags: number[], extra: { type: number; flags: number }[] = []): Uint8Array {
  const phdrs = [...flags.map((f) => ({ type: 1, flags: f })), ...extra];
  const b = Buffer.alloc(64 + phdrs.length * 56);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  b.writeUInt16LE(2, 16);
  b.writeUInt16LE(62, 18);
  b.writeBigUInt64LE(64n, 32);
  b.writeUInt16LE(56, 54);
  b.writeUInt16LE(phdrs.length, 56);
  phdrs.forEach((p, i) => {
    b.writeUInt32LE(p.type, 64 + i * 56);
    b.writeUInt32LE(p.flags, 64 + i * 56 + 4);
  });
  return new Uint8Array(b);
}

test("inventory covers K1-K9 with every widened and K4 check", () => {
  const inv = gateKCheckInventory();
  assert.deepEqual(Object.keys(inv), ["K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "K9"]);
  assert.equal(Object.values(inv).flat().length, 60);
  assert.equal(new Set(Object.values(inv).flat()).size, 60);
});

test("kernel ELF checks: RX/R/RW passes, RWX fails, missing GNU_STACK is not-run", () => {
  const ok = evaluateKernelElfChecks(elf([5, 4, 6]));
  assert.deepEqual(ok.map((c) => c.result), ["pass", "pass", "not-run"]);
  assert.ok(ok[2].reason);
  const wx = evaluateKernelElfChecks(elf([5, 7]));
  assert.equal(wx.find((c) => c.checkId === "k2-elf64-wx-load-segments")?.result, "fail");
  const execStack = evaluateKernelElfChecks(elf([5, 6], [{ type: 0x6474e551, flags: 7 }]));
  assert.equal(execStack.find((c) => c.checkId === "k2-elf64-non-exec-stack")?.result, "fail");
  const nxStack = evaluateKernelElfChecks(elf([5, 6], [{ type: 0x6474e551, flags: 6 }]));
  assert.equal(nxStack.find((c) => c.checkId === "k2-elf64-non-exec-stack")?.result, "pass");
  assert.equal(evaluateKernelElfChecks(new Uint8Array(64))[0].result, "fail");
});

test("without a kernel image every check is not-run with a reason", () => {
  const domains = evaluateAiueosSubject(null);
  for (const d of domains) {
    assert.equal(d.status, "not-run");
    for (const c of d.checks) {
      assert.equal(c.result, "not-run");
      assert.ok(c.reason);
    }
  }
});

test("M3 markers are observations only and a failed group is not observed", () => {
  const obs = observeKernelPolicy("AIUEOS_M3_M2_HW_OK\nAIUEOS_M3_7735HS_PASS checks=145\n");
  assert.equal(obs.find((o) => o.marker === "AIUEOS_M3_M2_HW_OK")?.observed, true);
  assert.equal(obs.find((o) => o.marker === "AIUEOS_M3_M2_AOSP_OK")?.observed, false);
  assert.ok(obs.every((o) => o.countedAsCtsVts === false));
});

test("negative self-checks run", () => {
  assert.ok(AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT === 8);
  assert.ok(AIUEOS_SUBJECT_V3_NEGATIVE_SELF_CHECK_COUNT === 10);
  assert.equal(runAiueosSubjectNegativeSelfChecks().length, AIUEOS_SUBJECT_V4_NEGATIVE_SELF_CHECK_COUNT);
});

test("dry-run receipt verifies and counts nothing", () => {
  const r = runAiueosSubject({ repoRoot: REPO_ROOT });
  assert.equal(r.schema, AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2);
  assert.equal(r.mode, "dry-run");
  assert.deepEqual(r.checkCounts, { pass: 0, fail: 0, notRun: 60 });
  assert.deepEqual(r.kernelLayerCheckCounts, { pass: 0, fail: 0, notRun: 8 });
  assert.ok(r.kernelLayerChecks?.every((c) => c.result === "not-run" && c.countedAsCtsVts === false));
  verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT });
  assert.throws(() => verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true }), /live run/);
});

test("committed live v2 receipt verifies: AIUEOS kernel booted on gad KVM, 2 pass / 0 fail / 58 not-run CTS/VTS + 8/0/0 kernel-layer", () => {
  const r = committed();
  const v = verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.equal(r.schema, AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2);
  assert.deepEqual(v.checkCounts, { pass: 2, fail: 0, notRun: 58 });
  assert.deepEqual(v.kernelLayerCheckCounts, { pass: 8, fail: 0, notRun: 0 });
  assert.equal(r.mode, "live-gad-kvm");
  assert.equal(r.kernelBoot?.host, "gad");
  assert.equal(r.kernelBoot?.qemuExitCode, 85);
  assert.equal(r.kernelBoot?.kotobaRepoCommit, "a6116ec6b2eda7087c961148b2b344e543eb92e4");
  assert.equal(r.kernelBoot?.tcbAudit?.harnessCLines, 0);
  assert.equal(r.kernelBoot?.tcbAudit?.noNicControlTrapped, true);
  assert.equal(r.physicalScorePct, 0);
  assert.equal(r.devicePassCounted, false);
  assert.equal(r.shared6520Touched, false);
  assert.equal(r.kernelPolicyObservations.length, 13);
  assert.ok(r.kernelPolicyObservations.every((o) => o.observed && !o.countedAsCtsVts));
  assert.ok(r.kernelLayerChecks?.every((c) => c.result === "pass" && c.countedAsCtsVts === false));
  assert.deepEqual(
    r.domains.filter((d) => d.status === "pass").map((d) => d.domainId),
    ["K2"],
  );
  assert.deepEqual(evaluateKernelLayerChecks(r.kernelBoot), r.kernelLayerChecks);
});

test("legacy committed v1 receipt (2026-12-18) remains backward-compatible", () => {
  const r = legacyCommitted();
  assert.equal(r.schema, AIUEOS_SUBJECT_RECEIPT_SCHEMA);
  const v = verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.deepEqual(v.checkCounts, { pass: 2, fail: 0, notRun: 58 });
  assert.equal(v.kernelLayerCheckCounts, undefined);
});

test("tampering with a result, the ELF headers, PVH note, TCB audit, countedAsCtsVts or CID is refused", () => {
  const notRunAsPass = structuredClone(committed());
  notRunAsPass.domains[0].checks[0].result = "pass";
  notRunAsPass.domains[0].counts = { pass: 1, fail: 0, notRun: 3 };
  notRunAsPass.domains[0].status = "pass";
  notRunAsPass.checkCounts = { pass: 3, fail: 0, notRun: 57 };
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(notRunAsPass), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_WIDENED_COUNT_INFLATION",
  );

  const rwx = structuredClone(committed());
  const hdr = Buffer.from(rwx.kernelBoot!.elfHeaderAndPhdrsHex, "hex");
  hdr.writeUInt32LE(7, 64 + 4);
  rwx.kernelBoot!.elfHeaderAndPhdrsHex = hdr.toString("hex");
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(rwx), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_WIDENED_COUNT_INFLATION",
  );

  const badNote = structuredClone(committed());
  const nb = Buffer.from(badNote.kernelBoot!.pvhNoteBytesHex!, "hex");
  nb.writeUInt32LE(99, 8);
  badNote.kernelBoot!.pvhNoteBytesHex = nb.toString("hex");
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(badNote), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_WIDENED_COUNT_INFLATION",
  );

  const badTcb = structuredClone(committed());
  badTcb.kernelBoot!.tcbAudit!.harnessCLines = 12;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(badTcb), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_WIDENED_COUNT_INFLATION",
  );

  const klCounted = structuredClone(committed()) as unknown as { kernelLayerChecks: Array<{ countedAsCtsVts: boolean }> } & AiueosSubjectReceipt;
  klCounted.kernelLayerChecks[0].countedAsCtsVts = true;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(klCounted), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_WIDENED_COUNT_INFLATION",
  );

  const cid = structuredClone(committed());
  cid.note = `${cid.note} edited`;
  assert.throws(
    () => verifyAiueosSubjectReceipt(cid, { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_RECEIPT_CID_MISMATCH",
  );

  const physical = structuredClone(committed()) as unknown as Record<string, unknown>;
  physical.devicePassCounted = true;
  assert.throws(
    () => verifyAiueosSubjectReceipt(physical as unknown as AiueosSubjectReceipt, { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );
});

test("committed live v3 receipt (2027-01-03) verifies cleanly with zero score inflation", () => {
  const r = JSON.parse(readFileSync(resolve(REPO_ROOT, DEFAULT_AIUEOS_SUBJECT_V3_EVIDENCE_REL), "utf8")) as AiueosSubjectReceipt;
  assert.equal(r.schema, AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3);
  const v = verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.deepEqual(v.checkCounts, { pass: 2, fail: 0, notRun: 58 });
  assert.deepEqual(v.kernelLayerCheckCounts, { pass: 8, fail: 0, notRun: 0 });
  assert.equal(r.physicalScorePct, 0);
  assert.equal(r.strictHardwareVerified, false);
  assert.equal(r.hardwareGateScore, 0);
  assert.equal(r.hardwareDrivers, 15);
  assert.equal(r.devicePassCounted, false);
  assert.equal(r.shared6520Touched, false);
  assert.equal(r.uefiAvb2Boot?.countedAsCtsVts, false);
  assert.equal(r.uefiAvb2Boot?.amuRevision, "e3e1efb131933319f7e39ceef1ccffb9cd984004");
  assert.equal(r.dualIsaKernelSlices?.length, 10);
  assert.ok(r.dualIsaKernelSlices?.every((s) => s.auditErrors === 0 && s.countedAsCtsVts === false && s.physicalScorePct === 0));

  const inflateUefi = structuredClone(r);
  (inflateUefi.uefiAvb2Boot as unknown as Record<string, unknown>).countedAsCtsVts = true;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(inflateUefi), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const inflateSlice = structuredClone(r);
  (inflateSlice.dualIsaKernelSlices![0] as unknown as Record<string, unknown>).physicalScorePct = 1;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(inflateSlice), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const dropSlice = structuredClone(r);
  dropSlice.dualIsaKernelSlices!.pop();
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(dropSlice), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_RECEIPT_BINDING_MISMATCH",
  );

  const badHw = structuredClone(r) as unknown as Record<string, unknown>;
  badHw.hardwareGateScore = 1;
  assert.throws(
    () => verifyAiueosSubjectReceipt(badHw as unknown as AiueosSubjectReceipt, { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );
});

test("committed live v4 receipt (2027-01-03) verifies all 15-for-15 Dual-ISA slices with zero score inflation", () => {
  const r = JSON.parse(readFileSync(resolve(REPO_ROOT, DEFAULT_AIUEOS_SUBJECT_V4_EVIDENCE_REL), "utf8")) as AiueosSubjectReceipt;
  assert.equal(r.schema, AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4);
  const v = verifyAiueosSubjectReceipt(r, { repoRoot: REPO_ROOT, requireLiveExecution: true });
  assert.deepEqual(v.checkCounts, { pass: 2, fail: 0, notRun: 58 });
  assert.deepEqual(v.kernelLayerCheckCounts, { pass: 8, fail: 0, notRun: 0 });
  assert.equal(r.physicalScorePct, 0);
  assert.equal(r.strictHardwareVerified, false);
  assert.equal(r.hardwareGateScore, 0);
  assert.equal(r.hardwareDrivers, 15);
  assert.equal(r.devicePassCounted, false);
  assert.equal(r.shared6520Touched, false);
  assert.equal(r.uefiAvb2Boot?.countedAsCtsVts, false);
  assert.equal(r.dualIsaKernelSlices?.length, 15);
  assert.ok(
    r.dualIsaKernelSlices?.every(
      (s) =>
        s.auditErrors === 0 &&
        s.countedAsCtsVts === false &&
        s.physicalScorePct === 0 &&
        s.strictHardwareVerified === false &&
        s.hardwareGateScore === 0 &&
        s.requiresOwnerPhysicalGate === true &&
        s.unitTestsPassed === 3 &&
        s.unitTestsFailed === 0,
    ),
  );
  assert.equal(r.dualIsaKernelSummary?.kotobaMainCommit, DUAL_ISA_V4_KOTOBA_MAIN_COMMIT);
  assert.equal(r.dualIsaKernelSummary?.pinnedAmuRevision, DUAL_ISA_V4_PINNED_AMU_REVISION);
  assert.equal(r.dualIsaKernelSummary?.sliceCount, 15);
  assert.equal(r.dualIsaKernelSummary?.totalLiveChecks, DUAL_ISA_V4_EXPECTED_LIVE_CHECKS);
  assert.equal(r.dualIsaKernelSummary?.totalMutantsKilled, DUAL_ISA_V4_EXPECTED_MUTANTS);
  assert.equal(r.dualIsaKernelSummary?.totalMutantsSurvived, 0);
  assert.equal(r.dualIsaKernelSummary?.totalAuditErrors, 0);
  assert.equal(r.dualIsaKernelSummary?.totalUnitTestsPassed, DUAL_ISA_V4_EXPECTED_UNIT_TESTS);
  assert.equal(r.dualIsaKernelSummary?.totalUnitTestsFailed, 0);
  assert.equal(r.dualIsaKernelSummary?.countedAsCtsVts, false);

  const dropSlice = structuredClone(r);
  dropSlice.dualIsaKernelSlices!.pop();
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(dropSlice), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_RECEIPT_BINDING_MISMATCH",
  );

  const badSummary = structuredClone(r);
  badSummary.dualIsaKernelSummary!.totalLiveChecks += 1;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(badSummary), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_RECEIPT_BINDING_MISMATCH",
  );

  const inflateSummary = structuredClone(r);
  (inflateSummary.dualIsaKernelSummary as unknown as Record<string, unknown>).physicalScorePct = 1;
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(inflateSummary), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_PHYSICAL_GATE_VIOLATION",
  );

  const badV3Bind = structuredClone(r);
  badV3Bind.v3BaselineReceiptCid = "bafyreibad";
  assert.throws(
    () => verifyAiueosSubjectReceipt(sealAiueosSubjectPayload(badV3Bind), { repoRoot: REPO_ROOT }),
    (e: { code?: string }) => e.code === "ERR_RECEIPT_BINDING_MISMATCH",
  );
});
