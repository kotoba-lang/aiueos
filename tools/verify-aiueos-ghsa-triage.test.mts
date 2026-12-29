import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  buildGhsaTriageReceipt,
  DEFAULT_GHSA_TRIAGE_EVIDENCE_REL,
  EXPECTED_GHSA_IDS,
  GhsaTriageError,
  verifyGhsaTriageReceipt,
  type GhsaTriageReceipt,
} from "./verify-aiueos-ghsa-triage.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const RUNNER_PATH = resolve(REPO_ROOT, "tools/verify-aiueos-ghsa-triage.mts");
const EVIDENCE_PATH = resolve(REPO_ROOT, DEFAULT_GHSA_TRIAGE_EVIDENCE_REL);

function reseal(unsigned: Record<string, unknown>): GhsaTriageReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(unsigned as unknown as DagCborValue);
  return {
    ...(unsigned as unknown as Omit<GhsaTriageReceipt, "receiptCid" | "dagCborSha256" | "dagCborByteLength">),
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
}

function stripSeal(receipt: GhsaTriageReceipt): Record<string, unknown> {
  const copy = structuredClone(receipt) as Record<string, unknown>;
  delete copy.receiptCid;
  delete copy.dagCborSha256;
  delete copy.dagCborByteLength;
  return copy;
}

test("committed aiueos GHSA triage receipt verifies cleanly and matches all 10 GHSAs", () => {
  const raw = readFileSync(EVIDENCE_PATH, "utf8");
  const parsed = JSON.parse(raw) as GhsaTriageReceipt;
  const verified = verifyGhsaTriageReceipt(parsed, REPO_ROOT);
  assert.equal(verified.verified, true);
  assert.equal(verified.legacyAllAbsent, true);
  assert.deepEqual(verified.counts, {
    total: 10,
    fixedInAiueos: 0,
    stillLiveInAiueos: 0,
    migratedOrFixedUpstream: 1,
    stillLiveUpstreamKotoba: 9,
    bySeverity: { high: 3, medium: 4, low: 3 },
  });
  assert.deepEqual(
    parsed.advisories.map((a) => a.ghsaId),
    [...EXPECTED_GHSA_IDS],
  );
  assert.equal(parsed.governance.externalDisclosurePerformed, false);
  assert.equal(parsed.governance.advisoryStateMutated, false);
  assert.equal(parsed.governance.proposalOnly, true);
  assert.equal(parsed.governance.requiresOwnerDisclosureGate, true);
  assert.equal(parsed.governance.physicalScorePct, 0);
  assert.equal(parsed.governance.strictHardwareVerified, false);
  assert.equal(parsed.governance.hardwareGateScore, 0);
  assert.equal(parsed.governance.hardwareDriversMax, 15);

  const cliOut = execFileSync(process.execPath, [RUNNER_PATH, "--verify", DEFAULT_GHSA_TRIAGE_EVIDENCE_REL], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const cliJson = JSON.parse(cliOut) as { verified: boolean; receiptCid: string };
  assert.equal(cliJson.verified, true);
  assert.equal(cliJson.receiptCid, parsed.receiptCid);
});

test("dry-run produces deterministic identical DAG-CBOR CIDv1 across runs", () => {
  const a = buildGhsaTriageReceipt(REPO_ROOT);
  const b = buildGhsaTriageReceipt(REPO_ROOT);
  assert.equal(a.receiptCid, b.receiptCid);
  assert.equal(a.dagCborSha256, b.dagCborSha256);
  assert.equal(a.dagCborByteLength, b.dagCborByteLength);

  const cliOut = execFileSync(process.execPath, [RUNNER_PATH, "--dry-run"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const parsed = JSON.parse(cliOut) as GhsaTriageReceipt;
  assert.equal(parsed.receiptCid, a.receiptCid);
});

test("fail-closed: rejects tampered CID, missing/duplicate GHSA, disclosure mutation, score inflation, secrets, and legacy path reintroduction", () => {
  const base = buildGhsaTriageReceipt(REPO_ROOT);

  // 1. Tampered payload without reseal
  const tamperedPayload = structuredClone(base);
  tamperedPayload.auditedAt = "2026-12-30";
  assert.throws(
    () => verifyGhsaTriageReceipt(tamperedPayload, REPO_ROOT),
    (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_CID_MISMATCH",
  );

  // 2. Missing GHSA
  const missingUnsigned = stripSeal(base);
  missingUnsigned.advisories = (missingUnsigned.advisories as unknown[]).slice(0, 9);
  assert.throws(
    () => verifyGhsaTriageReceipt(reseal(missingUnsigned), REPO_ROOT),
    (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_MISSING_GHSA",
  );

  // 3. Duplicate GHSA
  const dupUnsigned = stripSeal(base);
  const dupList = structuredClone(dupUnsigned.advisories as unknown[]);
  dupList[9] = structuredClone(dupList[0]);
  dupUnsigned.advisories = dupList;
  assert.throws(
    () => verifyGhsaTriageReceipt(reseal(dupUnsigned), REPO_ROOT),
    (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_DUPLICATE_GHSA",
  );

  // 4. Advisory state mutated / external disclosure / missing owner gate
  for (const field of [
    ["advisoryStateMutated", true],
    ["externalDisclosurePerformed", true],
    ["requiresOwnerDisclosureGate", false],
    ["physicalScorePct", 1],
    ["strictHardwareVerified", true],
    ["hardwareGateScore", 1],
    ["hardwareDriversMax", 16],
  ] as const) {
    const u = stripSeal(base);
    (u.governance as Record<string, unknown>)[field[0]] = field[1];
    assert.throws(
      () => verifyGhsaTriageReceipt(reseal(u), REPO_ROOT),
      (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_GOVERNANCE_VIOLATION",
      `Expected ERR_GOVERNANCE_VIOLATION for ${field[0]}=${String(field[1])}`,
    );
  }

  // 5. Secret material leak
  const secretUnsigned = stripSeal(base);
  (secretUnsigned.repositories as { aiueos: Record<string, unknown> }).aiueos.movedFilesNote =
    ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic-test-leak"].join("");
  assert.throws(() => verifyGhsaTriageReceipt(reseal(secretUnsigned), REPO_ROOT));

  // 6. Legacy vulnerable path reintroduced
  const tmpRepo = mkdtempSync(resolve(tmpdir(), "aiueos-ghsa-legacy-"));
  try {
    const legacyFile = resolve(tmpRepo, "os/aiueos/kernel/tls13.c");
    mkdirSync(dirname(legacyFile), { recursive: true });
    writeFileSync(legacyFile, "// synthetic legacy check\n", "utf8");
    assert.throws(
      () => buildGhsaTriageReceipt(tmpRepo),
      (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_LEGACY_AIUEOS_PATH_PRESENT",
    );
    assert.throws(
      () => verifyGhsaTriageReceipt(base, tmpRepo),
      (err: unknown) => err instanceof GhsaTriageError && err.code === "ERR_LEGACY_AIUEOS_PATH_PRESENT",
    );
  } finally {
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});
