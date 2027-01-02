import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  buildZygoteArtRefreshReceipt,
  DEFAULT_ZYGOTE_REFRESH_REL,
  verifyZygoteArtRefreshReceipt,
  ZygoteArtRefreshError,
  type ZygoteArtRefreshReceipt,
} from "./verify-zygote-art-dex-oracle-20270103.mts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL_PATH = resolve(REPO_ROOT, "tools/verify-zygote-art-dex-oracle-20270103.mts");
const RECEIPT_PATH = resolve(REPO_ROOT, DEFAULT_ZYGOTE_REFRESH_REL);

function stripAndReseal(base: ZygoteArtRefreshReceipt, mutate: (u: Record<string, unknown>) => void): ZygoteArtRefreshReceipt {
  const u = structuredClone(base) as unknown as Record<string, unknown>;
  delete u.receiptCid;
  delete u.dagCborSha256;
  delete u.dagCborByteLength;
  mutate(u);
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(u as unknown as DagCborValue);
  return {
    ...(u as unknown as Omit<ZygoteArtRefreshReceipt, "receiptCid" | "dagCborSha256" | "dagCborByteLength">),
    receiptCid: cid,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.byteLength,
  };
}

test("committed 20270103 Zygote/ART/DEX/APK refresh receipt verifies cleanly and keeps KVM slices separated", () => {
  const raw = readFileSync(RECEIPT_PATH, "utf8");
  const parsed = JSON.parse(raw) as ZygoteArtRefreshReceipt;
  const res = verifyZygoteArtRefreshReceipt(parsed, REPO_ROOT);
  assert.equal(res.verified, true);
  assert.equal(res.receiptCid, parsed.receiptCid);
  assert.equal(res.sliceCount, 3);
  assert.equal(parsed.baselineCuttlefishGateJ.reExecutedLiveCuttlefishInThisRefresh, false);
  assert.equal(parsed.softwareKvmSlices.countedAsCuttlefishRuntime, false);
  assert.equal(parsed.softwareKvmSlices.countedAsPhysicalHardware, false);
  assert.equal(parsed.failClosedRemainingGates.liveArtApkRuntimeVerified, false);
  assert.equal(parsed.failClosedRemainingGates.cuttlefishK11Complete, false);
  assert.deepEqual(
    parsed.softwareKvmSlices.slices.map((s) => [s.sliceName, s.prNumber, s.kvmChecksPassed, s.mutantsKilled]),
    [
      ["os-zygote-art-apk", 1567, 72, 22],
      ["os-bionic-linker", 1566, 67, 20],
      ["os-system-server", 1564, 86, 21],
    ],
  );

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--verify", DEFAULT_ZYGOTE_REFRESH_REL], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const cliJson = JSON.parse(cliOut) as { verified: boolean; receiptCid: string };
  assert.equal(cliJson.verified, true);
  assert.equal(cliJson.receiptCid, parsed.receiptCid);
});

test("20270103 Zygote/ART/DEX/APK builder produces deterministic DAG-CBOR CIDv1", () => {
  const a = buildZygoteArtRefreshReceipt(REPO_ROOT);
  const b = buildZygoteArtRefreshReceipt(REPO_ROOT);
  assert.equal(a.receiptCid, b.receiptCid);
  assert.equal(a.dagCborSha256, b.dagCborSha256);
  assert.equal(a.dagCborByteLength, b.dagCborByteLength);

  const cliOut = execFileSync(process.execPath, [TOOL_PATH, "--dry-run"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal((JSON.parse(cliOut) as ZygoteArtRefreshReceipt).receiptCid, a.receiptCid);
});

test("fail-closed: rejects tampered CID, score inflation, Cuttlefish conflation, K11 fake pass, and forbidden tokens", () => {
  const base = buildZygoteArtRefreshReceipt(REPO_ROOT);

  const tampered = structuredClone(base);
  tampered.refreshedAt = "2027-01-04";
  assert.throws(
    () => verifyZygoteArtRefreshReceipt(tampered, REPO_ROOT),
    (e: unknown) => e instanceof ZygoteArtRefreshError && e.code === "ERR_CID_MISMATCH",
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
        verifyZygoteArtRefreshReceipt(
          stripAndReseal(base, (u) => {
            u[key] = val;
          }),
          REPO_ROOT,
        ),
      (e: unknown) => e instanceof ZygoteArtRefreshError && e.code === "ERR_PHYSICAL_GATE_VIOLATION",
    );
  }

  assert.throws(
    () =>
      verifyZygoteArtRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.softwareKvmSlices as Record<string, unknown>).countedAsCuttlefishRuntime = true;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof ZygoteArtRefreshError && e.code === "ERR_SEPARATION_VIOLATION",
  );

  assert.throws(
    () =>
      verifyZygoteArtRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.failClosedRemainingGates as Record<string, unknown>).cuttlefishK11Complete = true;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof ZygoteArtRefreshError && e.code === "ERR_FAIL_CLOSED_GATE_VIOLATION",
  );

  assert.throws(
    () =>
      verifyZygoteArtRefreshReceipt(
        stripAndReseal(base, (u) => {
          (u.baselineCuttlefishGateJ as Record<string, unknown>).reExecutedLiveCuttlefishInThisRefresh = true;
        }),
        REPO_ROOT,
      ),
    (e: unknown) => e instanceof ZygoteArtRefreshError && e.code === "ERR_BASELINE_BINDING_MISMATCH",
  );

  assert.throws(() =>
    verifyZygoteArtRefreshReceipt(
      stripAndReseal(base, (u) => {
        u.note = "7735hs-609d34";
      }),
      REPO_ROOT,
    ),
  );
});
