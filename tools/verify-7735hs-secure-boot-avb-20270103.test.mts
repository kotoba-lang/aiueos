import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  buildSecureBootAvbRefreshReceipt,
  DEFAULT_SB_AVB2_REFRESH_REL,
  EXPECTED_SB_AVB2_PR_REFS,
  SecureBootAvbRefreshError,
  verifySecureBootAvbRefreshReceipt,
  type SecureBootAvbRefreshReceipt,
} from "./verify-7735hs-secure-boot-avb-20270103.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL_PATH = resolve(REPO_ROOT, "tools/verify-7735hs-secure-boot-avb-20270103.mts");
const RECEIPT_PATH = resolve(REPO_ROOT, DEFAULT_SB_AVB2_REFRESH_REL);

function stripAndReseal(base: SecureBootAvbRefreshReceipt, mutate: (u: Record<string, unknown>) => void): SecureBootAvbRefreshReceipt {
  const u = structuredClone(base) as unknown as Record<string, unknown>;
  delete u.receiptCid;
  delete u.dagCborSha256;
  delete u.dagCborByteLength;
  mutate(u);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(u as unknown as DagCborValue);
  return {
    ...(u as unknown as Omit<SecureBootAvbRefreshReceipt, "receiptCid" | "dagCborSha256" | "dagCborByteLength">),
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
}

test("committed 20270103 SecureBoot/AVB2 refresh receipt verifies cleanly and binds 20261215 baseline", () => {
  const raw = readFileSync(RECEIPT_PATH, "utf8");
  const parsed = JSON.parse(raw) as SecureBootAvbRefreshReceipt;
  const res = verifySecureBootAvbRefreshReceipt(parsed, REPO_ROOT);
  assert.equal(res.verified, true);
  assert.equal(res.receiptCid, parsed.receiptCid);
  assert.deepEqual(parsed.softwareKvmEvidence.prRefs, [...EXPECTED_SB_AVB2_PR_REFS]);
  assert.equal(parsed.softwareKvmEvidence.ring0Avb2AbKernel.kvmChecksPassed, 89);
  assert.equal(parsed.softwareKvmEvidence.ring0Avb2AbKernel.nistFips1804Sha256KatsIncluded, 4);
  assert.equal(parsed.softwareKvmEvidence.ring0Avb2AbKernel.mutantsKilled, 32);
  assert.equal(parsed.softwareKvmEvidence.realHighBssLayout.highBssRangeHex, "0x400000..0x600000");

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--verify", DEFAULT_SB_AVB2_REFRESH_REL], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const cliJson = JSON.parse(cliOut) as { verified: boolean; receiptCid: string };
  assert.equal(cliJson.verified, true);
  assert.equal(cliJson.receiptCid, parsed.receiptCid);
});

test("20270103 SecureBoot/AVB2 builder produces deterministic DAG-CBOR CIDv1", () => {
  const a = buildSecureBootAvbRefreshReceipt(REPO_ROOT);
  const b = buildSecureBootAvbRefreshReceipt(REPO_ROOT);
  assert.equal(a.receiptCid, b.receiptCid);
  assert.equal(a.dagCborSha256, b.dagCborSha256);
  assert.equal(a.dagCborByteLength, b.dagCborByteLength);

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--dry-run"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal((JSON.parse(cliOut) as SecureBootAvbRefreshReceipt).receiptCid, a.receiptCid);
});

test("fail-closed: rejects tampered CID, score inflation, separation bypass, trust-anchor claim, bad baseline binding, and secret leaks", () => {
  const base = buildSecureBootAvbRefreshReceipt(REPO_ROOT);

  const tampered = structuredClone(base);
  tampered.refreshedAt = "2027-01-04";
  assert.throws(
    () => verifySecureBootAvbRefreshReceipt(tampered, REPO_ROOT),
    (e: unknown) => e instanceof SecureBootAvbRefreshError && e.code === "ERR_CID_MISMATCH",
  );

  for (const [key, val] of [
    ["physicalScorePct", 1],
    ["strictHardwareVerified", true],
    ["hardwareGateScore", 1],
    ["hardwareDrivers", 16],
    ["requiresOwnerPhysicalGate", false],
  ] as const) {
    assert.throws(
      () =>
        verifySecureBootAvbRefreshReceipt(
          stripAndReseal(base, (u) => {
            u[key] = val;
          }),
          REPO_ROOT,
        ),
      (e: unknown) => e instanceof SecureBootAvbRefreshError && e.code === "ERR_PHYSICAL_GATE_VIOLATION",
    );
  }

  assert.throws(
    () =>
      verifySecureBootAvbRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.softwareKvmEvidence as Record<string, unknown>).countedAsPhysicalHardware = true;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof SecureBootAvbRefreshError && e.code === "ERR_SEPARATION_VIOLATION",
  );

  assert.throws(
    () =>
      verifySecureBootAvbRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.failClosedRemainingGates as Record<string, unknown>).productionTrustAnchorProvisioned = true;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof SecureBootAvbRefreshError && e.code === "ERR_FAIL_CLOSED_GATE_VIOLATION",
  );

  assert.throws(
    () =>
      verifySecureBootAvbRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.baselineCryptoSim as Record<string, unknown>).fileSha256 = "0".repeat(64);
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof SecureBootAvbRefreshError && e.code === "ERR_BASELINE_BINDING_MISMATCH",
  );

  assert.throws(() =>
    verifySecureBootAvbRefreshReceipt(
      stripAndReseal(base, (u) => {
        u.note = ["-----", "BEGIN ", "PRIVATE", " KEY", "----- synthetic"].join("");
      }),
      REPO_ROOT,
    ),
  );
});
