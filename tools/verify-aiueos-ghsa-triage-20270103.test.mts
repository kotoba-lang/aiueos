import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { EXPECTED_GHSA_IDS } from "./verify-aiueos-ghsa-triage.mts";
import {
  buildGhsaTriageV2Receipt,
  DEFAULT_GHSA_TRIAGE_V2_REL,
  GhsaTriageV2Error,
  verifyGhsaTriageV2Receipt,
  type GhsaTriageV2Receipt,
} from "./verify-aiueos-ghsa-triage-20270103.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL_PATH = resolve(REPO_ROOT, "tools/verify-aiueos-ghsa-triage-20270103.mts");
const RECEIPT_PATH = resolve(REPO_ROOT, DEFAULT_GHSA_TRIAGE_V2_REL);

function stripAndReseal(base: GhsaTriageV2Receipt, mutate: (u: Record<string, unknown>) => void): GhsaTriageV2Receipt {
  const u = structuredClone(base) as unknown as Record<string, unknown>;
  delete u.receiptCid;
  delete u.dagCborSha256;
  delete u.dagCborByteLength;
  mutate(u);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(u as unknown as DagCborValue);
  return {
    ...(u as unknown as Omit<GhsaTriageV2Receipt, "receiptCid" | "dagCborSha256" | "dagCborByteLength">),
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
}

test("committed 20270103 GHSA triage v2 receipt verifies cleanly and matches all 10 GHSAs", () => {
  const raw = readFileSync(RECEIPT_PATH, "utf8");
  const parsed = JSON.parse(raw) as GhsaTriageV2Receipt;
  const res = verifyGhsaTriageV2Receipt(parsed, REPO_ROOT);
  assert.equal(res.verified, true);
  assert.equal(res.receiptCid, parsed.receiptCid);
  assert.equal(res.openDependabotAlerts, 0);
  assert.equal(res.remediatedUpstreamKotoba, 10);
  assert.deepEqual(
    parsed.upstreamRemediations.map((r) => r.ghsaId),
    [...EXPECTED_GHSA_IDS],
  );
  assert.equal(parsed.liveGitHubApiChecks.dependabotAlerts.fixed, 11);
  assert.equal(parsed.liveGitHubApiChecks.codeScanningAlerts.unavailableFailClosed, true);
  assert.equal(parsed.liveGitHubApiChecks.securityAdvisories.triage, 10);

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--verify", DEFAULT_GHSA_TRIAGE_V2_REL], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const cliJson = JSON.parse(cliOut) as { verified: boolean; receiptCid: string };
  assert.equal(cliJson.verified, true);
  assert.equal(cliJson.receiptCid, parsed.receiptCid);
});

test("20270103 GHSA triage v2 builder produces deterministic DAG-CBOR CIDv1", () => {
  const a = buildGhsaTriageV2Receipt(REPO_ROOT);
  const b = buildGhsaTriageV2Receipt(REPO_ROOT);
  assert.equal(a.receiptCid, b.receiptCid);
  assert.equal(a.dagCborSha256, b.dagCborSha256);
  assert.equal(a.dagCborByteLength, b.dagCborByteLength);

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--dry-run"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal((JSON.parse(cliOut) as GhsaTriageV2Receipt).receiptCid, a.receiptCid);
});

test("fail-closed: rejects tampered CID, governance bypass, API fail-open, missing/duplicate GHSA, secrets, and legacy path reintroduction", () => {
  const base = buildGhsaTriageV2Receipt(REPO_ROOT);

  const tampered = structuredClone(base);
  tampered.auditedAt = "2027-01-04";
  assert.throws(
    () => verifyGhsaTriageV2Receipt(tampered, REPO_ROOT),
    (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_CID_MISMATCH",
  );

  for (const [field, val] of [
    ["externalDisclosurePerformed", true],
    ["advisoryStateMutated", true],
    ["requiresOwnerDisclosureGate", false],
    ["physicalScorePct", 1],
    ["strictHardwareVerified", true],
    ["hardwareGateScore", 1],
    ["hardwareDriversMax", 16],
  ] as const) {
    assert.throws(
      () =>
        verifyGhsaTriageV2Receipt(
          stripAndReseal(base, (u) => {
            (u.governance as Record<string, unknown>)[field] = val;
          }),
          REPO_ROOT,
        ),
      (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_GOVERNANCE_VIOLATION",
    );
  }

  assert.throws(
    () =>
      verifyGhsaTriageV2Receipt(
        stripAndReseal(base, (u) => {
          ((u.liveGitHubApiChecks as Record<string, unknown>).codeScanningAlerts as Record<string, unknown>).unavailableFailClosed = false;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_API_CHECK_VIOLATION",
  );

  assert.throws(
    () =>
      verifyGhsaTriageV2Receipt(
        stripAndReseal(base, (u) => {
          u.upstreamRemediations = (u.upstreamRemediations as unknown[]).slice(0, 9);
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_MISSING_GHSA",
  );

  assert.throws(
    () =>
      verifyGhsaTriageV2Receipt(
        stripAndReseal(base, (u) => {
          const list = structuredClone(u.upstreamRemediations as unknown[]);
          list[9] = structuredClone(list[0]);
          u.upstreamRemediations = list;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_DUPLICATE_GHSA",
  );

  assert.throws(() =>
    verifyGhsaTriageV2Receipt(
      stripAndReseal(base, (u) => {
        u.note = ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic"].join("");
      }),
      REPO_ROOT,
    ),
  );

  const tmpRepo = mkdtempSync(resolve(tmpdir(), "aiueos-ghsa-v2-legacy-"));
  try {
    const legacyFile = resolve(tmpRepo, "os/aiueos/kernel/tls13.c");
    mkdirSync(dirname(legacyFile), { recursive: true });
    writeFileSync(legacyFile, "// synthetic legacy check\n", "utf8");
    assert.throws(
      () => buildGhsaTriageV2Receipt(tmpRepo),
      (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_LEGACY_AIUEOS_PATH_PRESENT",
    );
    assert.throws(
      () => verifyGhsaTriageV2Receipt(base, tmpRepo),
      (e: unknown) => e instanceof GhsaTriageV2Error && e.code === "ERR_LEGACY_AIUEOS_PATH_PRESENT",
    );
  } finally {
    rmSync(tmpRepo, { recursive: true, force: true });
  }
});
