import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import type { GadProbeResult } from "./aosp-oracle-harness.mts";
import type { HostQemuTooling } from "./p5-7735hs-accept.mts";
import {
  parseOracleCliArgs,
  QemuOracleError,
  run7735hsQemuOracle,
  runCuttlefishProbe,
  runParitySummary,
  runQemuProbe,
  type CuttlefishProbeOutput,
  type ParitySummaryOutput,
  type QemuCapabilityProbeResult,
  type QemuProbeOutput,
} from "./run-7735hs-qemu-oracle.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const RUNNER_PATH = resolve(REPO_ROOT, "tools/run-7735hs-qemu-oracle.mts");
const ACCEPT_PATH = resolve(REPO_ROOT, "tools/p5-7735hs-accept.mts");

const MOCK_TOOLING_READY: HostQemuTooling = {
  qemuBinary: "/opt/homebrew/bin/qemu-system-x86_64",
  qemuVersion: "QEMU emulator version 11.1.3",
  ovmfCodePath: "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
  readyForLocalQemuRun: true,
};

const MOCK_TOOLING_MISSING: HostQemuTooling = {
  qemuBinary: null,
  qemuVersion: null,
  ovmfCodePath: null,
  readyForLocalQemuRun: false,
};

const MOCK_CAPS_VERIFIED: QemuCapabilityProbeResult = {
  executed: true,
  probeStatus: "capabilities-verified",
  q35Supported: true,
  nvme512eSupported: true,
  e1000eSupported: true,
  ovmfReadable: true,
  nonDestructive: true,
  egressRestricted: true,
  note: "Mocked bounded non-destructive capability verification.",
};

const MOCK_GAD_OFFLINE: GadProbeResult = {
  hostAlias: "gad",
  hostIp: "100.82.98.110",
  vmKind: "awai-vm-android",
  probeExecuted: true,
  sshReachable: false,
  kvmReady: false,
  cuttlefishProcessesDetected: false,
  adbOnlineDeviceCount: 0,
  cuttlefishOnline: false,
  oracleStatus: "offline-unverified",
  devicePassCounted: false,
  ctsScoreCounted: false,
  props: null,
  note: "Mocked offline gad probe.",
};

const MOCK_GAD_ONLINE: GadProbeResult = {
  hostAlias: "gad",
  hostIp: "100.82.98.110",
  vmKind: "awai-vm-android",
  probeExecuted: true,
  sshReachable: true,
  kvmReady: true,
  cuttlefishProcessesDetected: true,
  adbOnlineDeviceCount: 1,
  cuttlefishOnline: true,
  oracleStatus: "online-observed",
  devicePassCounted: false,
  ctsScoreCounted: false,
  props: {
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
  },
  note: "Mocked read-only online gad Android 17 Cuttlefish probe.",
};

function expectOracleError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => {
      assert.ok(
        err instanceof QemuOracleError,
        `expected QemuOracleError(${expectedCode}), got ${String(err)}`,
      );
      assert.equal(err.code, expectedCode);
      return true;
    },
    `expected QemuOracleError(${expectedCode})`,
  );
}

test("qemu-probe --dry-run emits reproducible evidenceLevel='qemu' receipt with physicalScorePct=0 and bounded non-destructive plan", () => {
  const run1 = runQemuProbe({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => MOCK_TOOLING_READY,
  });
  const run2 = runQemuProbe({
    repoRoot: REPO_ROOT,
    dryRun: true,
    detectQemuFn: () => MOCK_TOOLING_READY,
  });

  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.evidenceLevel, "qemu");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.machine, "q35");
  assert.equal(run1.firmware, "OVMF");
  assert.equal(run1.storage.device, "nvme");
  assert.equal(run1.storage.logicalSectorBytes, 512);
  assert.equal(run1.storage.physicalSectorBytes, 4096);
  assert.equal(run1.storage.gptPartitions?.length, 14);
  assert.equal(run1.nic, "e1000e");
  assert.equal(run1.display, "gop");
  assert.equal(run1.probeExecution.executed, false);
  assert.equal(run1.probeExecution.probeStatus, "dry-run-planned");
  assert.ok(run1.qemuCommandPlan.includes("q35"));
  assert.ok(
    run1.qemuCommandPlan.some(
      (arg) => arg.includes("logical_block_size=512") && arg.includes("physical_block_size=4096"),
    ),
  );
  assert.ok(run1.qemuCommandPlan.some((arg) => arg.includes("snapshot=on")));
  assert.ok(run1.qemuCommandPlan.some((arg) => arg.includes("restrict=on")));
});

test("qemu-probe non-dry-run verifies capabilities when ready and degrades cleanly when tooling is missing", () => {
  const verified = runQemuProbe({
    repoRoot: REPO_ROOT,
    dryRun: false,
    detectQemuFn: () => MOCK_TOOLING_READY,
    probeQemuCapsFn: () => MOCK_CAPS_VERIFIED,
  });
  assert.equal(verified.probeExecution.executed, true);
  assert.equal(verified.probeExecution.probeStatus, "capabilities-verified");
  assert.equal(verified.evidenceLevel, "qemu");
  assert.equal(verified.physicalScorePct, 0);
  assert.ok(verified.bootMarkers?.includes("QEMU_CAP_NVME_512E_VERIFIED"));

  const missing = runQemuProbe({
    repoRoot: REPO_ROOT,
    dryRun: false,
    detectQemuFn: () => MOCK_TOOLING_MISSING,
  });
  assert.equal(missing.probeExecution.executed, false);
  assert.equal(missing.probeExecution.probeStatus, "tooling-unavailable");
  assert.equal(missing.evidenceLevel, "qemu");
  assert.equal(missing.physicalScorePct, 0);
});

test("cuttlefish-probe skips SSH by default, falls back to offline-unverified when unreachable, and keeps physicalScorePct=0 when online", () => {
  // 1. Default (no --live-gad): zero SSH probe
  let sshCalled = false;
  const skipped = runCuttlefishProbe({
    repoRoot: REPO_ROOT,
    dryRun: false,
    liveGad: false,
    probeGadFn: () => {
      sshCalled = true;
      return MOCK_GAD_ONLINE;
    },
  });
  assert.equal(sshCalled, false);
  assert.equal(skipped.gadProbe.probeExecuted, false);
  assert.equal(skipped.gadProbe.oracleStatus, "offline-unverified");
  assert.equal(skipped.evidenceLevel, "cuttlefish-oracle");
  assert.equal(skipped.physicalScorePct, 0);
  assert.equal(skipped.physicalAcceptanceClaimed, false);

  // 2. --live-gad when gad is offline/unreachable -> clean offline-unverified fallback
  const offline = runCuttlefishProbe({
    repoRoot: REPO_ROOT,
    dryRun: false,
    liveGad: true,
    probeGadFn: () => MOCK_GAD_OFFLINE,
  });
  assert.equal(offline.gadProbe.probeExecuted, true);
  assert.equal(offline.gadProbe.cuttlefishOnline, false);
  assert.equal(offline.gadProbe.oracleStatus, "offline-unverified");
  assert.equal(offline.surfaceSummary.verifiedParityBp, 0);
  assert.equal(offline.surfaceSummary.gapBp, 1000);
  assert.equal(offline.physicalScorePct, 0);

  // 3. --live-gad when Android 17 Cuttlefish is online -> read-only props captured, physicalScorePct stays 0
  const online = runCuttlefishProbe({
    repoRoot: REPO_ROOT,
    dryRun: false,
    liveGad: true,
    probeGadFn: () => MOCK_GAD_ONLINE,
  });
  assert.equal(online.gadProbe.oracleStatus, "online-observed");
  assert.equal(online.gadProbe.cuttlefishOnline, true);
  assert.equal(online.gadProbe.props?.release, "17");
  assert.equal(online.gadProbe.devicePassCounted, false);
  assert.equal(online.gadProbe.ctsScoreCounted, false);
  assert.equal(online.physicalScorePct, 0);
  assert.equal(online.physicalAcceptanceClaimed, false);
  assert.equal(online.surfaceSummary.surfaceCount, 36);
  assert.equal(online.surfaceSummary.layerCount, 10);
});

test("parity-summary emits deterministic JSON + Markdown 55-row / 36-surface LineageOS 24 gap & P5 readiness summary", () => {
  const s1 = runParitySummary({ repoRoot: REPO_ROOT });
  const s2 = runParitySummary({ repoRoot: REPO_ROOT });

  assert.match(s1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(s1.receiptCid, s2.receiptCid);
  assert.equal(s1.dagCborSha256, s2.dagCborSha256);
  assert.equal(s1.markdown, s2.markdown);

  assert.equal(s1.requiresOwnerPhysicalGate, true);
  assert.equal(s1.physicalScorePct, 0);
  assert.equal(s1.physicalAcceptanceClaimed, false);

  assert.equal(s1.payload.scorecardSummary.rowCount, 55);
  assert.equal(s1.payload.scorecardSummary.weightSum, 100);
  assert.equal(s1.payload.scorecardSummary.mappedToSurfacesRowCount, 55);
  assert.equal(s1.payload.scorecardSummary.categories.length, 9);
  assert.equal(
    s1.payload.scorecardSummary.deviceLevelRowCount +
      s1.payload.scorecardSummary.releaseLevelRowCount,
    55,
  );

  assert.equal(s1.payload.lineage24GapSummary.layerCount, 10);
  assert.equal(s1.payload.lineage24GapSummary.surfaceCount, 36);
  assert.equal(s1.payload.lineage24GapSummary.totalWeightBp, 1000);
  assert.equal(s1.payload.lineage24GapSummary.verifiedParityBp, 0);
  assert.equal(s1.payload.lineage24GapSummary.gapBp, 1000);
  assert.equal(
    s1.payload.lineage24GapSummary.layers.reduce((sum, l) => sum + l.surfaceCount, 0),
    36,
  );

  assert.equal(s1.payload.hardwareReadiness.yellowCarpBlobCount, 12);
  assert.equal(s1.payload.hardwareReadiness.gptPartitionCount, 14);
  assert.equal(s1.payload.hardwareReadiness.logicalSectorBytes, 512);
  assert.equal(s1.payload.hardwareReadiness.diskBytes, 256_060_514_304);

  assert.ok(s1.markdown.includes("55 Rows, Weight 100, Physical 0%"));
  assert.ok(s1.markdown.includes("36 Surfaces Across 10 Layers"));
  assert.ok(s1.markdown.includes(s1.payload.manifestCid));
});

test("fail-closed CLI parser & subprocess reject prohibited flags, evidence conflation, and protected physical hosts", () => {
  assert.deepEqual(parseOracleCliArgs(["--mode", "qemu-probe", "--dry-run"]), {
    mode: "qemu-probe",
    dryRun: true,
    liveGad: false,
    format: "json",
    outPath: null,
    markdownOutPath: null,
  });

  expectOracleError(() => parseOracleCliArgs(["--mode", "bogus"]), "ERR_UNKNOWN_MODE");
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "cuttlefish-probe", "--vm-kind", "awai-vm-linux"]),
    "ERR_RETIRED_LINUX_VM_PREMISE",
  );
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "qemu-probe", "--allow-otehon-fallback"]),
    "ERR_OTEHON_RUNTIME_FALLBACK",
  );
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "qemu-probe", "--count-qemu-as-physical"]),
    "ERR_EVIDENCE_CONFLATION",
  );
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "qemu-probe", "--physical-score-pct", "50"]),
    "ERR_EVIDENCE_CONFLATION",
  );
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "qemu-probe", "--out", "/tmp/10.10.10.99.json"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );
  expectOracleError(
    () => parseOracleCliArgs(["--mode", "qemu-probe", "--out", "/tmp/glkvm.local.json"]),
    "ERR_FORBIDDEN_PHYSICAL_HOST",
  );

  const rejections: Array<{ args: string[]; code: string }> = [
    { args: ["--mode", "unknown"], code: "ERR_UNKNOWN_MODE" },
    { args: ["--mode", "qemu-probe", "--linux-vm"], code: "ERR_RETIRED_LINUX_VM_PREMISE" },
    { args: ["--mode", "qemu-probe", "--count-qemu-as-physical"], code: "ERR_EVIDENCE_CONFLATION" },
    { args: ["--mode", "cuttlefish-probe", "--out", "/tmp/7735hs-609d34.json"], code: "ERR_FORBIDDEN_PHYSICAL_HOST" },
  ];

  for (const tc of rejections) {
    let failed = false;
    try {
      execFileSync(process.execPath, [RUNNER_PATH, ...tc.args], {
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
    assert.equal(failed, true, `CLI must fail with exit 2 for ${tc.args.join(" ")}`);
  }
});

test("CLI subprocess E2E: qemu-probe receipt is accepted by p5-7735hs-accept.mts --mode qemu-mimic, and parity-summary + cuttlefish-probe succeed", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "aiueos-qemu-oracle-e2e-"));
  try {
    // 1. qemu-probe --dry-run --out <receipt> -> feed directly into p5-7735hs-accept.mts --mode qemu-mimic
    const qemuReceiptPath = join(tmpDir, "qemu-probe-receipt.json");
    const qemuStdout = execFileSync(
      process.execPath,
      [RUNNER_PATH, "--mode", "qemu-probe", "--dry-run", "--out", qemuReceiptPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    const qemuOut = JSON.parse(qemuStdout) as QemuProbeOutput;
    assert.equal(qemuOut.evidenceLevel, "qemu");
    assert.equal(qemuOut.physicalScorePct, 0);

    const acceptQemuStdout = execFileSync(
      process.execPath,
      [ACCEPT_PATH, "--mode", "qemu-mimic", "--receipt", qemuReceiptPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    const acceptQemu = JSON.parse(acceptQemuStdout) as {
      evidenceLevel: string;
      physicalScorePct: number;
      physicalAcceptanceClaimed: boolean;
      receiptCid: string;
    };
    assert.equal(acceptQemu.evidenceLevel, "qemu");
    assert.equal(acceptQemu.physicalScorePct, 0);
    assert.equal(acceptQemu.physicalAcceptanceClaimed, false);
    assert.equal(acceptQemu.receiptCid, qemuOut.p5AcceptReceiptCid);

    // 2. cuttlefish-probe --dry-run -> feed cuttlefishDiffReceipt into p5-7735hs-accept.mts --mode cuttlefish-diff
    const cfStdout = execFileSync(
      process.execPath,
      [RUNNER_PATH, "--mode", "cuttlefish-probe", "--dry-run"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    const cfOut = JSON.parse(cfStdout) as CuttlefishProbeOutput;
    assert.equal(cfOut.evidenceLevel, "cuttlefish-oracle");
    assert.equal(cfOut.physicalScorePct, 0);
    assert.equal(cfOut.gadProbe.oracleStatus, "dry-run-not-probed");

    const cfDiffPath = join(tmpDir, "cuttlefish-diff-receipt.json");
    writeFileSync(cfDiffPath, `${JSON.stringify(cfOut.cuttlefishDiffReceipt, null, 2)}\n`, "utf8");
    const acceptCfStdout = execFileSync(
      process.execPath,
      [ACCEPT_PATH, "--mode", "cuttlefish-diff", "--receipt", cfDiffPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    const acceptCf = JSON.parse(acceptCfStdout) as {
      evidenceLevel: string;
      physicalScorePct: number;
      receiptCid: string;
    };
    assert.equal(acceptCf.evidenceLevel, "cuttlefish-oracle");
    assert.equal(acceptCf.physicalScorePct, 0);
    assert.equal(acceptCf.receiptCid, cfOut.p5AcceptReceiptCid);

    // 3. parity-summary JSON + --markdown-out + --format markdown
    const mdPath = join(tmpDir, "parity-summary.md");
    const parityStdout = execFileSync(
      process.execPath,
      [RUNNER_PATH, "--mode", "parity-summary", "--markdown-out", mdPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    const parityOut = JSON.parse(parityStdout) as ParitySummaryOutput;
    assert.equal(parityOut.payload.scorecardSummary.rowCount, 55);
    assert.equal(parityOut.payload.lineage24GapSummary.surfaceCount, 36);
    assert.equal(parityOut.physicalScorePct, 0);
    assert.equal(readFileSync(mdPath, "utf8"), parityOut.markdown);

    const mdOnlyStdout = execFileSync(
      process.execPath,
      [RUNNER_PATH, "--mode", "parity-summary", "--format", "markdown"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    assert.equal(mdOnlyStdout, parityOut.markdown);

    // 4. Programmatic run7735hsQemuOracle check
    const prog = run7735hsQemuOracle(["--mode", "parity-summary"], { repoRoot: REPO_ROOT });
    assert.equal(prog.mode, "parity-summary");
    assert.equal(prog.receiptCid, parityOut.receiptCid);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
