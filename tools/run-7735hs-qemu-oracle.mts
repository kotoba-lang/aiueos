import { execFileSync } from "node:child_process";
import { accessSync, constants as fsConstants, mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import {
  computeDagCborCidV1,
  probeLiveGadOracle,
  type DagCborValue,
  type GadProbeResult,
} from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  type P5RamLiveManifestOutput,
} from "./build-7735hs-p5-manifest.mts";
import {
  detectHostQemuTooling,
  evaluateCuttlefishDiff,
  evaluateQemuMimic,
  loadAndValidateDistributionProfile,
  type CuttlefishDiffReceiptInput,
  type HostQemuTooling,
  type QemuMimicReceiptInput,
} from "./p5-7735hs-accept.mts";

export type OracleRunnerMode = "qemu-probe" | "cuttlefish-probe" | "parity-summary";
export type OutputFormat = "json" | "markdown";

export class QemuOracleError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "QemuOracleError";
    this.code = code;
  }
}

export interface ParsedOracleCliArgs {
  mode: OracleRunnerMode;
  dryRun: boolean;
  liveGad: boolean;
  format: OutputFormat;
  outPath: string | null;
  markdownOutPath: string | null;
}

export interface QemuCapabilityProbeResult {
  executed: boolean;
  probeStatus: "dry-run-planned" | "tooling-unavailable" | "capabilities-verified" | "capabilities-incomplete";
  q35Supported: boolean;
  nvme512eSupported: boolean;
  e1000eSupported: boolean;
  ovmfReadable: boolean;
  nonDestructive: true;
  egressRestricted: true;
  note: string;
}

export interface QemuProbeOutput extends QemuMimicReceiptInput {
  schema: "aiueos.qemu-mimic-receipt.v1";
  mode: "qemu-probe";
  dryRun: boolean;
  evidenceLevel: "qemu";
  physicalScorePct: 0;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  receiptCid: string;
  receiptCidType: ":cid/p5-7735hs-qemu-oracle-receipt";
  dagCborSha256: string;
  dagCborByteLength: number;
  manifestCid: string;
  p5AcceptReceiptCid: string;
  hostTooling: HostQemuTooling;
  qemuCommandPlan: string[];
  probeExecution: QemuCapabilityProbeResult;
}

export interface CuttlefishProbeOutput {
  schema: "aiueos.7735hs-cuttlefish-probe.v1";
  mode: "cuttlefish-probe";
  dryRun: boolean;
  liveGadRequested: boolean;
  evidenceLevel: "cuttlefish-oracle";
  physicalScorePct: 0;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  vmKind: "awai-vm-android";
  receiptCid: string;
  receiptCidType: ":cid/p5-7735hs-cuttlefish-probe-receipt";
  dagCborSha256: string;
  dagCborByteLength: number;
  manifestCid: string;
  p5AcceptReceiptCid: string;
  gadProbe: GadProbeResult;
  cuttlefishDiffReceipt: CuttlefishDiffReceiptInput;
  surfaceSummary: {
    layerCount: number;
    surfaceCount: number;
    totalWeightBp: number;
    verifiedParityBp: number;
    gapBp: number;
    parityPct: number;
    gapPct: number;
  };
}

export interface ScorecardCategorySummary {
  category: string;
  rowCount: number;
  weight: number;
  deviceRowCount: number;
  releaseRowCount: number;
  physicalAchievedWeight: 0;
}

export interface Lineage24LayerSummary {
  layer: string;
  parentSurfaceId: string;
  name: string;
  weightBp: number;
  surfaceCount: number;
  vectorBackedSurfaceCount: number;
  mappedScorecardRowCount: number;
  verifiedParityBp: 0;
  gapBp: number;
  otehonOracleRef: string;
}

export interface ParitySummaryPayload {
  schema: "aiueos.7735hs-p5-parity-summary.v1";
  cidType: ":cid/p5-7735hs-parity-summary";
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  manifestCid: string;
  cuttlefishBaselineReceiptCid: string;
  evidenceLevel: "design";
  requiresOwnerPhysicalGate: true;
  physicalAcceptanceStatus: "unverified";
  physicalScorePct: 0;
  physicalAcceptanceClaimed: false;
  sourceBindings: {
    profilePath: string;
    profileSha256: string;
    hardwarePath: string;
    hardwareSha256: string;
  };
  scorecardSummary: {
    schema: string;
    rowCount: number;
    weightSum: number;
    deviceLevelRowCount: number;
    deviceLevelWeight: number;
    releaseLevelRowCount: number;
    releaseLevelWeight: number;
    mappedToSurfacesRowCount: number;
    physicalScorePct: 0;
    categories: ScorecardCategorySummary[];
  };
  lineage24GapSummary: {
    repository: string;
    lineageosVersion: string;
    androidVersion: string;
    manifestCommit: string;
    projectCount: number;
    vmKind: "awai-vm-android";
    layerCount: number;
    surfaceCount: number;
    totalWeightBp: number;
    verifiedParityBp: 0;
    gapBp: number;
    parityPct: 0;
    gapPct: 100;
    layers: Lineage24LayerSummary[];
  };
  hardwareReadiness: {
    deviceId: string;
    cpuModel: string;
    gpuModel: string;
    yellowCarpBlobCount: number;
    diskBytes: number;
    sectorFormat: "512e";
    logicalSectorBytes: 512;
    physicalSectorBytes: 4096;
    gptPartitionCount: number;
    nicDrivers: string[];
    uefiSecureBootKeys: string[];
    reject4Kn: true;
  };
}

export interface ParitySummaryOutput {
  mode: "parity-summary";
  receiptCid: string;
  receiptCidType: ":cid/p5-7735hs-parity-summary";
  dagCborSha256: string;
  dagCborByteLength: number;
  evidenceLevel: "design";
  requiresOwnerPhysicalGate: true;
  physicalScorePct: 0;
  physicalAcceptanceClaimed: false;
  payload: ParitySummaryPayload;
  markdown: string;
}

export interface OracleRunnerOptions {
  repoRoot?: string;
  detectQemuFn?: () => HostQemuTooling;
  probeQemuCapsFn?: (tooling: HostQemuTooling) => QemuCapabilityProbeResult;
  probeGadFn?: () => GadProbeResult;
}

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_PHYSICAL_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "glkvm.local"];

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((t) => lower === t || lower.includes(t)) ||
    lower.includes("linux")
  );
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Argument Parser
// ---------------------------------------------------------------------------

export function parseOracleCliArgs(argv: string[]): ParsedOracleCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    const lower = token.toLowerCase();

    if (FORBIDDEN_PHYSICAL_HOST_TOKENS.some((host) => lower.includes(host))) {
      throw new QemuOracleError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing protected physical host/KVM target (${token}); this runner never touches physical 7735hs-609d34 (10.10.10.99) or glkvm.local.`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new QemuOracleError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011; only awai-vm-android is permitted.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const value = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(value)) {
        throw new QemuOracleError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${value}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
      if (value !== "awai-vm-android") {
        throw new QemuOracleError(
          "ERR_UNKNOWN_FLAG",
          `Unsupported --vm-kind=${value}; only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new QemuOracleError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (LineageOS 24 / network-awai/awai-os) is a read-only differential oracle only; runtime fallback is forbidden (AGENTS.md / ADR-0026 D18).",
      );
    }
    if (
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=") ||
      token === "--count-cuttlefish-as-physical" ||
      token.startsWith("--count-cuttlefish-as-physical=") ||
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=")
    ) {
      throw new QemuOracleError(
        "ERR_EVIDENCE_CONFLATION",
        "KOTOBA-296 strictly forbids conflating QEMU or Cuttlefish oracle runs with physical 7735HS P5 acceptance.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (!Number.isFinite(num) || num !== 0) {
        throw new QemuOracleError(
          "ERR_EVIDENCE_CONFLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain 0 in QEMU/Cuttlefish oracle runs (KOTOBA-296).`,
        );
      }
    }
  }

  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        mode: { type: "string" },
        "dry-run": { type: "boolean", default: false },
        "live-gad": { type: "boolean", default: false },
        format: { type: "string", default: "json" },
        out: { type: "string" },
        "markdown-out": { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new QemuOracleError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode = parsed.values.mode;
  if (
    rawMode !== "qemu-probe" &&
    rawMode !== "cuttlefish-probe" &&
    rawMode !== "parity-summary"
  ) {
    throw new QemuOracleError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode=${String(rawMode ?? "<missing>")}; expected 'qemu-probe', 'cuttlefish-probe', or 'parity-summary'.`,
    );
  }

  const rawFormat = parsed.values.format ?? "json";
  if (rawFormat !== "json" && rawFormat !== "markdown") {
    throw new QemuOracleError(
      "ERR_UNKNOWN_FLAG",
      `Unsupported --format=${String(rawFormat)}; expected 'json' or 'markdown'.`,
    );
  }

  return {
    mode: rawMode,
    dryRun: Boolean(parsed.values["dry-run"]),
    liveGad: Boolean(parsed.values["live-gad"]),
    format: rawFormat,
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
    markdownOutPath:
      typeof parsed.values["markdown-out"] === "string" ? parsed.values["markdown-out"] : null,
  };
}

// ---------------------------------------------------------------------------
// Bounded Non-Destructive Local QEMU Capability Probe
// ---------------------------------------------------------------------------

export function buildQemuMimicCommandPlan(tooling: HostQemuTooling): string[] {
  return [
    tooling.qemuBinary ?? "qemu-system-x86_64",
    "-machine",
    "q35",
    "-m",
    "2048",
    "-cpu",
    "qemu64",
    "-nographic",
    "-no-reboot",
    "-drive",
    `if=pflash,format=raw,readonly=on,file=${tooling.ovmfCodePath ?? "<OVMF_CODE.fd>"}`,
    "-drive",
    "file=<nvme-512e-ephemeral.img>,if=none,id=nvme0,format=raw,snapshot=on",
    "-device",
    "nvme,drive=nvme0,serial=7735HS-MIMIC,logical_block_size=512,physical_block_size=4096",
    "-netdev",
    "user,id=net0,restrict=on",
    "-device",
    "e1000e,netdev=net0",
    "-vga",
    "std",
  ];
}

export function probeLocalQemuCapabilities(tooling: HostQemuTooling): QemuCapabilityProbeResult {
  if (!tooling.qemuBinary || !tooling.ovmfCodePath) {
    return {
      executed: false,
      probeStatus: "tooling-unavailable",
      q35Supported: false,
      nvme512eSupported: false,
      e1000eSupported: false,
      ovmfReadable: Boolean(tooling.ovmfCodePath),
      nonDestructive: true,
      egressRestricted: true,
      note: "Local qemu-system-x86_64 or OVMF firmware code image not found; command plan emitted without execution (evidenceLevel='qemu', physicalScorePct=0).",
    };
  }

  let q35Supported = false;
  let nvme512eSupported = false;
  let e1000eSupported = false;
  let ovmfReadable = false;

  try {
    accessSync(tooling.ovmfCodePath, fsConstants.R_OK);
    ovmfReadable = true;
  } catch {
    ovmfReadable = false;
  }

  try {
    const machineOut = execFileSync(tooling.qemuBinary, ["-machine", "help"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5000,
    });
    q35Supported = /^q35\b/m.test(machineOut);
  } catch {
    q35Supported = false;
  }

  try {
    const nvmeOut = execFileSync(tooling.qemuBinary, ["-device", "nvme,help"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5000,
    });
    nvme512eSupported =
      nvmeOut.includes("logical_block_size=") && nvmeOut.includes("physical_block_size=");
  } catch {
    nvme512eSupported = false;
  }

  try {
    const nicOut = execFileSync(tooling.qemuBinary, ["-device", "e1000e,help"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5000,
    });
    e1000eSupported = nicOut.includes("e1000e options");
  } catch {
    e1000eSupported = false;
  }

  const allOk = q35Supported && nvme512eSupported && e1000eSupported && ovmfReadable;
  return {
    executed: true,
    probeStatus: allOk ? "capabilities-verified" : "capabilities-incomplete",
    q35Supported,
    nvme512eSupported,
    e1000eSupported,
    ovmfReadable,
    nonDestructive: true,
    egressRestricted: true,
    note: allOk
      ? "Verified local QEMU q35, OVMF readonly code file, NVMe 512e block-size options, and e1000e NIC non-destructively (KOTOBA-296: evidenceLevel='qemu', physicalScorePct=0)."
      : "Bounded local QEMU capability probe completed with incomplete device/OVMF support (KOTOBA-296: evidenceLevel='qemu', physicalScorePct=0).",
  };
}

// ---------------------------------------------------------------------------
// Mode 1: --mode qemu-probe
// ---------------------------------------------------------------------------

export function runQemuProbe(
  options: OracleRunnerOptions & { dryRun: boolean },
): QemuProbeOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const manifest = build7735hsP5Manifest({ repoRoot });
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const tooling = (options.detectQemuFn ?? detectHostQemuTooling)();
  const qemuCommandPlan = buildQemuMimicCommandPlan(tooling);

  const probeExecution: QemuCapabilityProbeResult = options.dryRun
    ? {
        executed: false,
        probeStatus: "dry-run-planned",
        q35Supported: false,
        nvme512eSupported: false,
        e1000eSupported: false,
        ovmfReadable: Boolean(tooling.ovmfCodePath),
        nonDestructive: true,
        egressRestricted: true,
        note: "Dry-run evaluated local QEMU/OVMF tooling and emitted bounded non-destructive q35+NVMe(512e)+e1000e plan (KOTOBA-296: physicalScorePct=0).",
      }
    : (options.probeQemuCapsFn ?? probeLocalQemuCapabilities)(tooling);

  const bootMarkers: string[] = ["QEMU_PLAN_Q35_OVMF_NVME_512E_E1000E_GOP"];
  if (probeExecution.q35Supported) bootMarkers.push("QEMU_CAP_Q35_VERIFIED");
  if (probeExecution.ovmfReadable) bootMarkers.push("QEMU_CAP_OVMF_READABLE");
  if (probeExecution.nvme512eSupported) bootMarkers.push("QEMU_CAP_NVME_512E_VERIFIED");
  if (probeExecution.e1000eSupported) bootMarkers.push("QEMU_CAP_E1000E_VERIFIED");

  const receiptInput: QemuMimicReceiptInput = {
    schema: "aiueos.qemu-mimic-receipt.v1",
    evidenceLevel: "qemu",
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    machine: "q35",
    firmware: "OVMF",
    storage: {
      device: "nvme",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      diskBytes: manifest.payload.storageGptGeometry.diskBytes,
      gptPartitions: manifest.payload.storageGptGeometry.partitions.map((p) => ({
        number: p.number,
        name: p.name,
        firstLba: p.firstLba,
        sectors: p.sectors,
        guid: p.guid,
        typeGuid: p.typeGuid,
      })),
    },
    nic: "e1000e",
    display: "gop",
    bootMarkers,
  };

  // Self-verify strict compatibility with tools/p5-7735hs-accept.mts --mode qemu-mimic
  const p5Accept = evaluateQemuMimic(bundle, receiptInput, false, tooling);

  const canonicalForCid = {
    schema: receiptInput.schema,
    cidType: ":cid/p5-7735hs-qemu-oracle-receipt",
    mode: "qemu-probe",
    dryRun: options.dryRun,
    evidenceLevel: "qemu",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    manifestCid: manifest.manifestCid,
    p5AcceptReceiptCid: p5Accept.receiptCid,
    receiptInput,
    hostTooling: tooling,
    qemuCommandPlan,
    probeExecution,
  };
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalForCid as unknown as DagCborValue,
  );

  return {
    ...receiptInput,
    schema: "aiueos.qemu-mimic-receipt.v1",
    mode: "qemu-probe",
    dryRun: options.dryRun,
    evidenceLevel: "qemu",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-qemu-oracle-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    manifestCid: manifest.manifestCid,
    p5AcceptReceiptCid: p5Accept.receiptCid,
    hostTooling: tooling,
    qemuCommandPlan,
    probeExecution,
  };
}

// ---------------------------------------------------------------------------
// Mode 2: --mode cuttlefish-probe
// ---------------------------------------------------------------------------

export function runCuttlefishProbe(
  options: OracleRunnerOptions & { dryRun: boolean; liveGad: boolean },
): CuttlefishProbeOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const manifest = build7735hsP5Manifest({ repoRoot });
  const bundle = loadAndValidateDistributionProfile(repoRoot);

  let gadProbe: GadProbeResult;
  if (options.liveGad && !options.dryRun) {
    // Strictly read-only probe against gad@100.82.98.110; zero writes to gad /, falls back cleanly to offline-unverified
    gadProbe = (options.probeGadFn ?? probeLiveGadOracle)();
  } else {
    gadProbe = {
      hostAlias: "gad",
      hostIp: "100.82.98.110",
      vmKind: "awai-vm-android",
      probeExecuted: false,
      sshReachable: false,
      kvmReady: false,
      cuttlefishProcessesDetected: false,
      adbOnlineDeviceCount: 0,
      cuttlefishOnline: false,
      oracleStatus: options.dryRun ? "dry-run-not-probed" : "offline-unverified",
      devicePassCounted: false,
      ctsScoreCounted: false,
      props: null,
      note: options.dryRun
        ? "Dry-run cuttlefish-probe executed zero SSH probes; recorded unverified per KOTOBA-296."
        : "Cuttlefish live probe skipped (pass --live-gad for read-only gad@100.82.98.110 check); recorded offline-unverified per KOTOBA-296.",
    };
  }

  // KOTOBA-296: live host props alone never fabricate surface parity; surfaces remain unverified until differential execution proves each surface.
  const cuttlefishDiffReceipt: CuttlefishDiffReceiptInput = {
    schema: "aiueos.cuttlefish-diff-receipt.v1",
    evidenceLevel: "cuttlefish-oracle",
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    otehonOracle: {
      repository: bundle.profile.otehonOracle.repository,
      lineageosVersion: bundle.profile.otehonOracle.lineageosVersion,
      androidVersion: bundle.profile.otehonOracle.androidVersion,
      manifestCommit: bundle.profile.otehonOracle.manifestCommit,
      hostAlias: gadProbe.hostAlias,
      vmKind: "awai-vm-android",
      oracleOnline: gadProbe.cuttlefishOnline,
    },
    surfaces: bundle.profile.cuttlefishCompatSurfaces.map((spec) => ({
      surfaceId: spec.surfaceId,
      status: "unverified",
      parityBp: 0,
      verifiedOnCuttlefish: false,
      gapKind: gadProbe.cuttlefishOnline ? "pending-differential-run" : "offline-unverified",
    })),
  };

  const p5Accept = evaluateCuttlefishDiff(bundle, cuttlefishDiffReceipt, false);
  const acceptSummary = p5Accept.payload.surfaceSummary as {
    totalWeightBp: number;
    verifiedParityBp: number;
    gapBp: number;
    parityPct: number;
    gapPct: number;
  };

  const surfaceSummary = {
    layerCount: manifest.payload.lineage24DifferentialSurfaces.layerCount,
    surfaceCount: manifest.payload.lineage24DifferentialSurfaces.surfaceCount,
    totalWeightBp: acceptSummary.totalWeightBp,
    verifiedParityBp: acceptSummary.verifiedParityBp,
    gapBp: acceptSummary.gapBp,
    parityPct: acceptSummary.parityPct,
    gapPct: acceptSummary.gapPct,
  };

  const canonicalForCid = {
    schema: "aiueos.7735hs-cuttlefish-probe.v1",
    cidType: ":cid/p5-7735hs-cuttlefish-probe-receipt",
    mode: "cuttlefish-probe",
    dryRun: options.dryRun,
    liveGadRequested: options.liveGad,
    evidenceLevel: "cuttlefish-oracle",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    manifestCid: manifest.manifestCid,
    p5AcceptReceiptCid: p5Accept.receiptCid,
    gadProbe,
    cuttlefishDiffReceipt,
    surfaceSummary,
  };
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    canonicalForCid as unknown as DagCborValue,
  );

  return {
    schema: "aiueos.7735hs-cuttlefish-probe.v1",
    mode: "cuttlefish-probe",
    dryRun: options.dryRun,
    liveGadRequested: options.liveGad,
    evidenceLevel: "cuttlefish-oracle",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    vmKind: "awai-vm-android",
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-cuttlefish-probe-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    manifestCid: manifest.manifestCid,
    p5AcceptReceiptCid: p5Accept.receiptCid,
    gadProbe,
    cuttlefishDiffReceipt,
    surfaceSummary,
  };
}

// ---------------------------------------------------------------------------
// Mode 3: --mode parity-summary
// ---------------------------------------------------------------------------

export function renderParitySummaryMarkdown(
  payload: ParitySummaryPayload,
  receiptCid: string,
): string {
  const lines: string[] = [];
  lines.push("# AIUEOS 7735HS P5 Readiness & LineageOS 24 Differential Parity Summary");
  lines.push("");
  lines.push(`- **Handan TOC Scope**: \`${payload.handanTocScope}\``);
  lines.push(`- **Linear Tracking**: ${payload.linearRefs.map((r) => `\`${r}\``).join(", ")}`);
  lines.push(`- **Manifest CIDv1**: \`${payload.manifestCid}\``);
  lines.push(`- **Summary CIDv1**: \`${receiptCid}\``);
  lines.push(`- **Cuttlefish Baseline Receipt CIDv1**: \`${payload.cuttlefishBaselineReceiptCid}\``);
  lines.push(
    `- **Physical Acceptance Status (\`KOTOBA-296\`)**: \`${payload.physicalAcceptanceStatus}\` | \`physicalScorePct: ${payload.physicalScorePct}\` | \`requiresOwnerPhysicalGate: ${String(payload.requiresOwnerPhysicalGate)}\``,
  );
  lines.push("");

  lines.push("## 1. 7735HS P5 Hardware Contract Readiness");
  lines.push("");
  lines.push("| Subsystem | Canonical Requirement |");
  lines.push("|---|---|");
  lines.push(`| CPU / Device | ${payload.hardwareReadiness.cpuModel} (\`${payload.hardwareReadiness.deviceId}\`) |`);
  lines.push(
    `| GPU / Firmware | ${payload.hardwareReadiness.gpuModel} (${payload.hardwareReadiness.yellowCarpBlobCount}/12 Yellow Carp blobs) |`,
  );
  lines.push(
    `| NVMe / GPT | ${payload.hardwareReadiness.diskBytes.toLocaleString("en-US")} B, \`${payload.hardwareReadiness.sectorFormat}\` (${payload.hardwareReadiness.logicalSectorBytes} B / ${payload.hardwareReadiness.physicalSectorBytes} B, \`reject4Kn=true\`), ${payload.hardwareReadiness.gptPartitionCount} A/B partitions |`,
  );
  lines.push(
    `| Ethernet NICs | ${payload.hardwareReadiness.nicDrivers.map((d) => `\`${d}\``).join(", ")} |`,
  );
  lines.push(
    `| UEFI Secure Boot | ${payload.hardwareReadiness.uefiSecureBootKeys.map((k) => `\`${k}\``).join(" -> ")} |`,
  );
  lines.push("");

  lines.push(
    `## 2. KOTOBA-1036 ChromeOS-Grade Scorecard (${payload.scorecardSummary.rowCount} Rows, Weight ${payload.scorecardSummary.weightSum}, Physical ${payload.scorecardSummary.physicalScorePct}%)`,
  );
  lines.push("");
  lines.push("| Category | Rows | Weight | Device-Level Rows | Release-Level Rows | Physical Achieved |");
  lines.push("|---|---:|---:|---:|---:|---:|");
  for (const cat of payload.scorecardSummary.categories) {
    lines.push(
      `| \`${cat.category}\` | ${cat.rowCount} | ${cat.weight} | ${cat.deviceRowCount} | ${cat.releaseRowCount} | ${cat.physicalAchievedWeight}% |`,
    );
  }
  lines.push(
    `| **Total** | **${payload.scorecardSummary.rowCount}** | **${payload.scorecardSummary.weightSum}** | **${payload.scorecardSummary.deviceLevelRowCount}** | **${payload.scorecardSummary.releaseLevelRowCount}** | **${payload.scorecardSummary.physicalScorePct}%** |`,
  );
  lines.push("");

  lines.push(
    `## 3. LineageOS 24 Differential Verification Surfaces (${payload.lineage24GapSummary.surfaceCount} Surfaces Across ${payload.lineage24GapSummary.layerCount} Layers)`,
  );
  lines.push("");
  lines.push(
    `- **Otehon Baseline**: \`${payload.lineage24GapSummary.repository}\` LineageOS \`${payload.lineage24GapSummary.lineageosVersion}\` (Android \`${payload.lineage24GapSummary.androidVersion}\`, commit \`${payload.lineage24GapSummary.manifestCommit}\`, \`${payload.lineage24GapSummary.projectCount}\` projects, VM \`${payload.lineage24GapSummary.vmKind}\`)`,
  );
  lines.push(
    `- **Parity vs Gap**: \`${payload.lineage24GapSummary.verifiedParityBp}/${payload.lineage24GapSummary.totalWeightBp} bp\` (${payload.lineage24GapSummary.parityPct}% parity, ${payload.lineage24GapSummary.gapPct}% gap — unverified = unachieved)`,
  );
  lines.push("");
  lines.push("| Layer | Parent Surface | Surfaces | Vector-Backed | Mapped Rows | Weight (bp) | Gap (bp) |");
  lines.push("|---|---|---:|---:|---:|---:|---:|");
  for (const layer of payload.lineage24GapSummary.layers) {
    lines.push(
      `| \`${layer.layer}\` | \`${layer.parentSurfaceId}\` | ${layer.surfaceCount} | ${layer.vectorBackedSurfaceCount} | ${layer.mappedScorecardRowCount} | ${layer.weightBp} | ${layer.gapBp} |`,
    );
  }
  lines.push("");

  return `${lines.join("\n")}\n`;
}

export function runParitySummary(
  options: { repoRoot?: string; manifest?: P5RamLiveManifestOutput } = {},
): ParitySummaryOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const manifest = options.manifest ?? build7735hsP5Manifest({ repoRoot });
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const cuttlefishBaseline = evaluateCuttlefishDiff(bundle, null, true);

  // Aggregate 55 scorecard rows by category in deterministic first-seen canonical order
  const catOrder: string[] = [];
  const catMap = new Map<string, ScorecardCategorySummary>();
  let deviceLevelRowCount = 0;
  let deviceLevelWeight = 0;
  let releaseLevelRowCount = 0;
  let releaseLevelWeight = 0;

  for (const row of manifest.payload.scorecardV1.rows) {
    if (!catMap.has(row.category)) {
      catOrder.push(row.category);
      catMap.set(row.category, {
        category: row.category,
        rowCount: 0,
        weight: 0,
        deviceRowCount: 0,
        releaseRowCount: 0,
        physicalAchievedWeight: 0,
      });
    }
    const entry = catMap.get(row.category)!;
    entry.rowCount += 1;
    entry.weight += row.weight;
    if (row.requiredLevel === "release") {
      entry.releaseRowCount += 1;
      releaseLevelRowCount += 1;
      releaseLevelWeight += row.weight;
    } else {
      entry.deviceRowCount += 1;
      deviceLevelRowCount += 1;
      deviceLevelWeight += row.weight;
    }
  }

  const mappedRowIds = new Set<string>();
  for (const s of manifest.payload.lineage24DifferentialSurfaces.surfaces) {
    for (const rowId of s.mappedScorecardRows) {
      mappedRowIds.add(rowId);
    }
  }

  // Aggregate 36 LineageOS 24 surfaces by 10 canonical layers (L0-L9)
  const layerSummaries: Lineage24LayerSummary[] =
    manifest.payload.lineage24DifferentialSurfaces.layers.map((layerSpec) => {
      const layerSurfaces = manifest.payload.lineage24DifferentialSurfaces.surfaces.filter(
        (s) => s.parentSurfaceId === layerSpec.surfaceId,
      );
      const vectorBackedSurfaceCount = layerSurfaces.filter(
        (s) => s.oracleVectorFamily !== null,
      ).length;
      const layerRowIds = new Set(layerSurfaces.flatMap((s) => s.mappedScorecardRows));
      return {
        layer: layerSpec.layer,
        parentSurfaceId: layerSpec.surfaceId,
        name: layerSpec.name,
        weightBp: layerSpec.weightBp,
        surfaceCount: layerSurfaces.length,
        vectorBackedSurfaceCount,
        mappedScorecardRowCount: layerRowIds.size,
        verifiedParityBp: 0,
        gapBp: layerSpec.weightBp,
        otehonOracleRef: layerSpec.otehonOracleRef,
      };
    });

  const payload: ParitySummaryPayload = {
    schema: "aiueos.7735hs-p5-parity-summary.v1",
    cidType: ":cid/p5-7735hs-parity-summary",
    handanTocScope: manifest.payload.handanTocScope,
    linearRefs: [...manifest.payload.linearRefs],
    manifestCid: manifest.manifestCid,
    cuttlefishBaselineReceiptCid: cuttlefishBaseline.receiptCid,
    evidenceLevel: "design",
    requiresOwnerPhysicalGate: true,
    physicalAcceptanceStatus: "unverified",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    sourceBindings: { ...manifest.payload.sourceBindings },
    scorecardSummary: {
      schema: manifest.payload.scorecardV1.schema,
      rowCount: manifest.payload.scorecardV1.rowCount,
      weightSum: manifest.payload.scorecardV1.weightSum,
      deviceLevelRowCount,
      deviceLevelWeight,
      releaseLevelRowCount,
      releaseLevelWeight,
      mappedToSurfacesRowCount: mappedRowIds.size,
      physicalScorePct: 0,
      categories: catOrder.map((c) => catMap.get(c)!),
    },
    lineage24GapSummary: {
      repository: manifest.payload.lineage24DifferentialSurfaces.repository,
      lineageosVersion: manifest.payload.lineage24DifferentialSurfaces.lineageosVersion,
      androidVersion: manifest.payload.lineage24DifferentialSurfaces.androidVersion,
      manifestCommit: manifest.payload.lineage24DifferentialSurfaces.manifestCommit,
      projectCount: manifest.payload.lineage24DifferentialSurfaces.projectCount,
      vmKind: "awai-vm-android",
      layerCount: manifest.payload.lineage24DifferentialSurfaces.layerCount,
      surfaceCount: manifest.payload.lineage24DifferentialSurfaces.surfaceCount,
      totalWeightBp: manifest.payload.lineage24DifferentialSurfaces.totalLayerWeightBp,
      verifiedParityBp: 0,
      gapBp: manifest.payload.lineage24DifferentialSurfaces.totalLayerWeightBp,
      parityPct: 0,
      gapPct: 100,
      layers: layerSummaries,
    },
    hardwareReadiness: {
      deviceId: manifest.payload.deviceId,
      cpuModel: bundle.hardware.cpu.modelName,
      gpuModel: `${manifest.payload.gpuFirmwareInventory.modelName} (${manifest.payload.gpuFirmwareInventory.codename} / ${manifest.payload.gpuFirmwareInventory.architecture})`,
      yellowCarpBlobCount: manifest.payload.gpuFirmwareInventory.yellowCarpBlobCount,
      diskBytes: manifest.payload.storageGptGeometry.diskBytes,
      sectorFormat: "512e",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      gptPartitionCount: manifest.payload.storageGptGeometry.partitionCount,
      nicDrivers: [...manifest.payload.nicInventory.ethernetDrivers],
      uefiSecureBootKeys: [...manifest.payload.uefiSecureBootPolicy.keyHierarchy],
      reject4Kn: true,
    },
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );
  const markdown = renderParitySummaryMarkdown(payload, cid);

  return {
    mode: "parity-summary",
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-parity-summary",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    evidenceLevel: "design",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    payload,
    markdown,
  };
}

// ---------------------------------------------------------------------------
// Top-Level CLI Runner & Entrypoint
// ---------------------------------------------------------------------------

export function run7735hsQemuOracle(
  argv: string[],
  options: OracleRunnerOptions = {},
): QemuProbeOutput | CuttlefishProbeOutput | ParitySummaryOutput {
  const cli = parseOracleCliArgs(argv);

  let output: QemuProbeOutput | CuttlefishProbeOutput | ParitySummaryOutput;
  if (cli.mode === "qemu-probe") {
    output = runQemuProbe({ ...options, dryRun: cli.dryRun });
  } else if (cli.mode === "cuttlefish-probe") {
    output = runCuttlefishProbe({
      ...options,
      dryRun: cli.dryRun,
      liveGad: cli.liveGad,
    });
  } else {
    output = runParitySummary({ repoRoot: options.repoRoot });
  }

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, `${JSON.stringify(output, null, 2)}\n`, "utf8");
  }

  if (cli.markdownOutPath && output.mode === "parity-summary") {
    const absMd = resolve(cli.markdownOutPath);
    mkdirSync(dirname(absMd), { recursive: true });
    writeFileSync(absMd, output.markdown, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const cli = parseOracleCliArgs(process.argv.slice(2));
    const output = run7735hsQemuOracle(process.argv.slice(2));
    if (cli.format === "markdown" && output.mode === "parity-summary") {
      process.stdout.write(output.markdown);
    } else {
      process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
    }
  } catch (err) {
    if (err instanceof QemuOracleError) {
      process.stderr.write(
        `${JSON.stringify({ ok: false, errorCode: err.code, message: err.message })}\n`,
      );
      process.exitCode = 2;
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `${JSON.stringify({ ok: false, errorCode: "ERR_UNEXPECTED", message: msg })}\n`,
      );
      process.exitCode = 1;
    }
  }
}
