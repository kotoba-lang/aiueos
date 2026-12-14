import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";

export type AcceptMode = "qemu-mimic" | "cuttlefish-diff" | "physical-p5-verify";
export type EvidenceLevel = "design" | "qemu" | "cuttlefish-oracle" | "device" | "release";
export type ScorecardRowStatus = "pass" | "partial" | "none";
export type SurfaceStatus = "parity" | "partial" | "gap" | "unverified";

export class P5AcceptanceError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "P5AcceptanceError";
    this.code = code;
  }
}

export interface ParsedCliArgs {
  mode: AcceptMode;
  dryRun: boolean;
  receiptPath: string | null;
  outPath: string | null;
}

export interface GptPartitionSpec {
  number: number;
  name: string;
  firstLba: number;
  sectors: number;
  guid: string;
  typeGuid: string;
}

export interface YellowCarpBlobSpec {
  path: string;
  subsystem: string;
}

export interface Hardware7735hsSpec {
  schema: string;
  id: string;
  deviceId: string;
  confirmedPhysicalReference: boolean;
  architecture: string;
  cpu: {
    vendor: string;
    modelName: string;
    codename: string;
    microarchitecture: string;
    isa: string;
    cores: number;
    threads: number;
    cpuid: {
      family: number;
      familyHex: string;
      model: number;
      modelHex: string;
      stepping: number;
      hypervisorBitMustBeZero: boolean;
    };
  };
  identity: {
    smbiosUuid: string;
    nvmeWwids: string[];
  };
  gpu: {
    vendor: string;
    modelName: string;
    codename: string;
    architecture: string;
    computeUnits: number;
    driver: string;
    linuxFirmwareRelease: string;
    linuxFirmwareRevision: string;
    yellowCarpFirmwareBlobCount: number;
    yellowCarpFirmwareBlobs: YellowCarpBlobSpec[];
  };
  storage: {
    interface: string;
    capacityGb: number;
    diskBytes: number;
    sectorFormat: string;
    logicalSectorBytes: number;
    physicalSectorBytes: number;
    reject4Kn: boolean;
    gpt: {
      scheme: string;
      diskGuid: string;
      partitionCount: number;
      partitions: GptPartitionSpec[];
    };
  };
  network: {
    ethernetDrivers: string[];
    primaryPhysicalNic: {
      vendor: string;
      driver: string;
      firmwareFamily: string;
    };
    supportedIntelNics: string[];
    qemuMimicNic: string;
  };
  firmware: {
    type: string;
    secureBoot: {
      required: boolean;
      keyHierarchy: string[];
      keyClass: string;
      certNamingPrefix: string;
    };
    display: {
      preBoot: string;
      runtime: string;
    };
  };
  qemuMimicProfile: {
    machine: string;
    firmware: string;
    storage: {
      device: string;
      logicalBlockSize: number;
      physicalBlockSize: number;
      sectorFormat: string;
    };
    nic: string;
    display: string;
    evidenceLevel: "qemu";
    physicalScorePct: 0;
    neverCountsAsPhysicalAcceptance: true;
  };
}

export interface ScorecardCanonicalRow {
  id: string;
  category: string;
  title: string;
  weight: number;
  required: boolean;
  requiredLevel: "device" | "release";
}

export interface CuttlefishSurfaceSpec {
  surfaceId: string;
  layer: string;
  name: string;
  weightBp: number;
  otehonOracleRef: string;
}

export interface DistributionProfileSpec {
  schema: string;
  id: string;
  name: string;
  base: string;
  sourceRepository: string;
  configurationOwner: string;
  physicalReferenceMachine: {
    hardwareSpecPath: string;
    cpu: string;
    architecture: string;
    physicalAcceptanceStatus: string;
    physicalScorePct: number;
  };
  otehonOracle: {
    repository: string;
    lineageosVersion: string;
    androidVersion: string;
    manifestCommit: string;
    projectCount: number;
    referenceTargets: string[];
    role: string;
    oracleVm: {
      vmKind: string;
      runtime: string;
      hypervisor: string;
      hostAlias: string;
      hostIp: string;
      retiredVmKinds: string[];
    };
  };
  invariants: {
    selfhostLanguage: string;
    selfhostCompiler: string;
    selfhostOnly: boolean;
    noAospRuntimeFallback: boolean;
    runtimeFallbackToLineageOs: boolean;
    noOtehonInReleaseRoute: boolean;
    noLinuxVmPremise: boolean;
    verificationSeparation: {
      ruleId: string;
      unverifiedEqualsUnachieved: boolean;
      qemuNeverCountsAsPhysical: boolean;
      cuttlefishNeverCountsAsPhysical: boolean;
      requireThirdPartyReadbackForPhysicalP5: boolean;
      require512eLogicalSectors: boolean;
      harnessPath: string;
    };
  };
  cuttlefishCompatSurfaces: CuttlefishSurfaceSpec[];
  scorecardV1: {
    schema: string;
    linearRef: string;
    verificationCharter: string;
    requiredRowCount: number;
    requiredWeightSum: number;
    rows: ScorecardCanonicalRow[];
  };
}

export interface LoadedProfileBundle {
  profilePath: string;
  profileSha256: string;
  hardwarePath: string;
  hardwareSha256: string;
  profile: DistributionProfileSpec;
  hardware: Hardware7735hsSpec;
}

export interface HostQemuTooling {
  qemuBinary: string | null;
  qemuVersion: string | null;
  ovmfCodePath: string | null;
  readyForLocalQemuRun: boolean;
}

export interface QemuMimicReceiptInput {
  schema?: string;
  evidenceLevel?: string;
  vmKind?: string;
  noAospRuntimeFallback?: boolean;
  runtimeFallbackToLineageOs?: boolean;
  noLinuxVmPremise?: boolean;
  machine: string;
  firmware: string;
  storage: {
    device: string;
    logicalSectorBytes: number;
    physicalSectorBytes?: number;
    diskBytes?: number;
    gptPartitions?: Array<{
      number: number;
      name: string;
      firstLba: number;
      sectors: number;
      guid?: string;
      typeGuid?: string;
    }>;
  };
  nic: string;
  display: string;
  bootMarkers?: string[];
}

export interface CuttlefishSurfaceObservation {
  surfaceId: string;
  status: SurfaceStatus;
  parityBp: number;
  verifiedOnCuttlefish: boolean;
  gapKind: string | null;
  note?: string;
}

export interface CuttlefishDiffReceiptInput {
  schema?: string;
  evidenceLevel?: string;
  vmKind?: string;
  noAospRuntimeFallback?: boolean;
  runtimeFallbackToLineageOs?: boolean;
  noLinuxVmPremise?: boolean;
  otehonOracle: {
    repository: string;
    lineageosVersion: string;
    androidVersion: string;
    manifestCommit: string;
    hostAlias?: string;
    vmKind: string;
    oracleOnline: boolean;
  };
  surfaces: CuttlefishSurfaceObservation[];
}

export interface PhysicalHardwareObservation {
  smbiosUuid: string;
  cpuid: {
    vendor: string;
    family: number;
    model: number;
    cores: number;
    threads: number;
    hypervisorPresent: boolean;
  };
  storage: {
    diskBytes: number;
    logicalSectorBytes: number;
    physicalSectorBytes?: number;
    gpt: {
      diskGuid: string;
      partitions: GptPartitionSpec[];
    };
  };
  gpu: {
    driver: string;
    loadedFirmwareBlobs: string[];
  };
  network: {
    nicDriver: string;
  };
  firmware: {
    uefi: boolean;
    secureBootEnabled: boolean;
    enrolledKeys: string[];
  };
}

export interface PhysicalScorecardRowObservation {
  id: string;
  weight: number;
  status: ScorecardRowStatus;
  rowEvidenceLevel: EvidenceLevel | "none";
  evidenceRef: string;
  qemuDeltaNote?: string;
}

export interface ThirdPartyReadbackAttestation {
  executorId: string;
  verifierId: string;
  verified: boolean;
  verifiedAt: string;
  receiptDigestSha256: string;
}

export interface PhysicalP5ReceiptInput {
  schema?: string;
  evidenceLevel: string;
  targetKind: string;
  vmKind?: string;
  noAospRuntimeFallback?: boolean;
  runtimeFallbackToLineageOs?: boolean;
  noLinuxVmPremise?: boolean;
  hardware: PhysicalHardwareObservation;
  scorecard: {
    schema?: string;
    rows: PhysicalScorecardRowObservation[];
  };
  thirdPartyReadback?: ThirdPartyReadbackAttestation | null;
}

export interface HarnessRunOptions {
  repoRoot?: string;
  detectQemuFn?: () => HostQemuTooling;
}

export interface P5AcceptanceOutput {
  receiptCid: string;
  receiptCidType: ":cid/p5-7735hs-acceptance-receipt";
  dagCborSha256: string;
  dagCborByteLength: number;
  mode: AcceptMode;
  evidenceLevel: EvidenceLevel;
  physicalScorePct: number;
  physicalAcceptanceClaimed: boolean;
  payload: Record<string, DagCborValue>;
}

const REQUIRED_SECURE_BOOT_KEYS = ["PK-v1", "KEK-v1", "db-v1", "db-v2"] as const;
const ALLOWED_PHYSICAL_NIC_DRIVERS = new Set(["r8169", "e1000e", "igc"]);
const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const OVMF_CANDIDATE_PATHS = [
  "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
  "/usr/local/share/qemu/edk2-x86_64-code.fd",
  "/usr/share/OVMF/OVMF_CODE.fd",
  "/usr/share/OVMF/OVMF_CODE_4M.fd",
  "/usr/share/edk2/ovmf/OVMF_CODE.fd",
  "/usr/share/qemu/OVMF.fd",
];

// ---------------------------------------------------------------------------
// Helpers: Invariant Guards & Canonical Evidence Digest
// ---------------------------------------------------------------------------

function normalizeUuid(uuid: string): string {
  return uuid.trim().toUpperCase();
}

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((t) => lower === t || lower.includes(t)) ||
    lower.includes("linux")
  );
}

export function assertNoOtehonFallback(record: {
  runtimeFallbackToLineageOs?: unknown;
  noAospRuntimeFallback?: unknown;
}): void {
  if (record.runtimeFallbackToLineageOs === true) {
    throw new P5AcceptanceError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Otehon (LineageOS 24 / network-awai/awai-os) is a read-only differential oracle only; runtimeFallbackToLineageOs=true is strictly forbidden (AGENTS.md / ADR-0026 D18).",
    );
  }
  if (record.noAospRuntimeFallback === false) {
    throw new P5AcceptanceError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "noAospRuntimeFallback=false is strictly forbidden; AIUEOS stays Kotoba/Amu selfhost-only (AGENTS.md / ADR-0026 D18).",
    );
  }
}

export function assertNoLinuxVmPremise(record: {
  vmKind?: unknown;
  noLinuxVmPremise?: unknown;
  linuxVmPremise?: unknown;
}): void {
  if (record.noLinuxVmPremise === false || record.linuxVmPremise === true) {
    throw new P5AcceptanceError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011; only Android OS VM (awai-vm-android) is permitted.",
    );
  }
  if (isRetiredLinuxVmValue(record.vmKind)) {
    throw new P5AcceptanceError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Rejected vmKind=${String(record.vmKind)}: Linux guest VMs are retired per ADR-0011; only awai-vm-android is permitted.`,
    );
  }
}

export function assertLogicalSector512e(logicalSectorBytes: unknown, context: string): void {
  if (logicalSectorBytes !== 512) {
    throw new P5AcceptanceError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `${context}: logicalSectorBytes must be exactly 512 (512e NVMe); got ${String(logicalSectorBytes)} (4Kn disks are refused fail-closed).`,
    );
  }
}

export function computePhysicalEvidenceDigest(
  hardware: PhysicalHardwareObservation,
  scorecard: { schema?: string; rows: PhysicalScorecardRowObservation[] },
): string {
  const canonicalPayload = {
    hardware: {
      smbiosUuid: normalizeUuid(hardware.smbiosUuid),
      cpuid: hardware.cpuid,
      storage: {
        diskBytes: hardware.storage.diskBytes,
        logicalSectorBytes: hardware.storage.logicalSectorBytes,
        physicalSectorBytes: hardware.storage.physicalSectorBytes ?? 4096,
        gpt: {
          diskGuid: normalizeUuid(hardware.storage.gpt.diskGuid),
          partitions: hardware.storage.gpt.partitions.map((p) => ({
            number: p.number,
            name: p.name,
            firstLba: p.firstLba,
            sectors: p.sectors,
            guid: normalizeUuid(p.guid),
            typeGuid: normalizeUuid(p.typeGuid),
          })),
        },
      },
      gpu: {
        driver: hardware.gpu.driver,
        loadedFirmwareBlobs: [...hardware.gpu.loadedFirmwareBlobs].sort(),
      },
      network: hardware.network,
      firmware: {
        uefi: hardware.firmware.uefi,
        secureBootEnabled: hardware.firmware.secureBootEnabled,
        enrolledKeys: [...hardware.firmware.enrolledKeys].sort(),
      },
    },
    scorecard: {
      schema: scorecard.schema ?? "aiueos.chromeos-scorecard.v1",
      rows: [...scorecard.rows]
        .sort((a, b) => a.id.localeCompare(b.id))
        .map((r) => ({
          id: r.id,
          weight: r.weight,
          status: r.status,
          rowEvidenceLevel: r.rowEvidenceLevel,
          evidenceRef: r.evidenceRef,
        })),
    },
  };
  const { sha256Hex } = computeDagCborCidV1(canonicalPayload as unknown as DagCborValue);
  return sha256Hex;
}

// ---------------------------------------------------------------------------
// CLI Argument Parser (Fail-Closed)
// ---------------------------------------------------------------------------

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new P5AcceptanceError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Linux guest VM premises (awai-vm-linux / Lima Linux) are retired per ADR-0011; only awai-vm-android is permitted.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const value = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(value)) {
        throw new P5AcceptanceError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${value}: Linux guest VMs are retired per ADR-0011; only awai-vm-android is permitted.`,
        );
      }
      if (value !== "awai-vm-android") {
        throw new P5AcceptanceError(
          "ERR_INVALID_VM_KIND",
          `Unsupported --vm-kind=${value}; only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new P5AcceptanceError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (LineageOS 24 / network-awai/awai-os) is a read-only differential oracle only and is strictly forbidden as an AIUEOS runtime fallback.",
      );
    }
    if (
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=") ||
      token === "--count-cuttlefish-as-physical" ||
      token.startsWith("--count-cuttlefish-as-physical=")
    ) {
      throw new P5AcceptanceError(
        "ERR_EVIDENCE_CONFLATION",
        "KOTOBA-296 strictly forbids conflating QEMU or Cuttlefish oracle evidence with physical 7735HS P5 acceptance.",
      );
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
        receipt: { type: "string" },
        out: { type: "string" },
        "vm-kind": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new P5AcceptanceError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode = parsed.values.mode;
  if (
    rawMode !== "qemu-mimic" &&
    rawMode !== "cuttlefish-diff" &&
    rawMode !== "physical-p5-verify"
  ) {
    throw new P5AcceptanceError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode=${String(rawMode ?? "<missing>")}; expected 'qemu-mimic', 'cuttlefish-diff', or 'physical-p5-verify'.`,
    );
  }

  return {
    mode: rawMode,
    dryRun: Boolean(parsed.values["dry-run"]),
    receiptPath: typeof parsed.values.receipt === "string" ? parsed.values.receipt : null,
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
  };
}

// ---------------------------------------------------------------------------
// Distribution Profile & 7735HS Hardware Spec Loader
// ---------------------------------------------------------------------------

export function loadAndValidateDistributionProfile(repoRoot: string): LoadedProfileBundle {
  const profileRel = "distributions/7735hs-lineageos24/profile.json";
  const hardwareRel = "distributions/7735hs-lineageos24/hardware-7735hs.json";
  const profileAbs = resolve(repoRoot, profileRel);
  const hardwareAbs = resolve(repoRoot, hardwareRel);

  const profileRaw = readFileSync(profileAbs, "utf8");
  const hardwareRaw = readFileSync(hardwareAbs, "utf8");

  const profile = JSON.parse(profileRaw) as DistributionProfileSpec;
  const hardware = JSON.parse(hardwareRaw) as Hardware7735hsSpec;

  assertNoOtehonFallback(profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: profile.invariants.noLinuxVmPremise,
  });

  if (profile.invariants.noAospRuntimeFallback !== true) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      "profile.json must declare invariants.noAospRuntimeFallback = true.",
    );
  }
  if (profile.invariants.noLinuxVmPremise !== true) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      "profile.json must declare invariants.noLinuxVmPremise = true.",
    );
  }
  if (profile.otehonOracle.oracleVm.vmKind !== "awai-vm-android") {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      "profile.json must pin oracleVm.vmKind to awai-vm-android.",
    );
  }

  assertLogicalSector512e(hardware.storage.logicalSectorBytes, "hardware-7735hs.json");
  if (hardware.storage.diskBytes !== 256060514304) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `hardware-7735hs.json diskBytes must be 256060514304, got ${hardware.storage.diskBytes}.`,
    );
  }
  if (hardware.storage.gpt.partitions.length !== 14) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `hardware-7735hs.json must define exactly 14 A/B GPT partitions, got ${hardware.storage.gpt.partitions.length}.`,
    );
  }
  if (hardware.gpu.yellowCarpFirmwareBlobs.length !== 12) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `hardware-7735hs.json must enumerate exactly 12 Radeon 680M Yellow Carp blobs, got ${hardware.gpu.yellowCarpFirmwareBlobs.length}.`,
    );
  }
  for (const key of REQUIRED_SECURE_BOOT_KEYS) {
    if (!hardware.firmware.secureBoot.keyHierarchy.includes(key)) {
      throw new P5AcceptanceError(
        "ERR_PROFILE_INTEGRITY",
        `hardware-7735hs.json missing required UEFI Secure Boot key ${key}.`,
      );
    }
  }

  if (profile.scorecardV1.rows.length !== 55) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `profile.json scorecardV1 must define exactly 55 required rows, got ${profile.scorecardV1.rows.length}.`,
    );
  }
  const scorecardWeightSum = profile.scorecardV1.rows.reduce((sum, r) => sum + r.weight, 0);
  if (scorecardWeightSum !== 100) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `profile.json scorecardV1 row weights must sum to 100, got ${scorecardWeightSum}.`,
    );
  }

  const surfaceWeightSum = profile.cuttlefishCompatSurfaces.reduce((sum, s) => sum + s.weightBp, 0);
  if (surfaceWeightSum !== 1000) {
    throw new P5AcceptanceError(
      "ERR_PROFILE_INTEGRITY",
      `profile.json cuttlefishCompatSurfaces weightBp must sum to 1000, got ${surfaceWeightSum}.`,
    );
  }

  return {
    profilePath: profileRel,
    profileSha256: createHash("sha256").update(profileRaw, "utf8").digest("hex"),
    hardwarePath: hardwareRel,
    hardwareSha256: createHash("sha256").update(hardwareRaw, "utf8").digest("hex"),
    profile,
    hardware,
  };
}

// ---------------------------------------------------------------------------
// Host QEMU / OVMF Detection (Read-Only)
// ---------------------------------------------------------------------------

export function detectHostQemuTooling(): HostQemuTooling {
  let qemuBinary: string | null = null;
  let qemuVersion: string | null = null;

  try {
    const resolved = execFileSync("which", ["qemu-system-x86_64"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000,
    }).trim();
    if (resolved) {
      qemuBinary = resolved;
      const verOut = execFileSync(resolved, ["--version"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 3000,
      });
      qemuVersion = verOut.split(/\r?\n/)[0]?.trim() || null;
    }
  } catch {
    qemuBinary = null;
    qemuVersion = null;
  }

  let ovmfCodePath: string | null = null;
  for (const candidate of OVMF_CANDIDATE_PATHS) {
    if (existsSync(candidate)) {
      ovmfCodePath = candidate;
      break;
    }
  }

  return {
    qemuBinary,
    qemuVersion,
    ovmfCodePath,
    readyForLocalQemuRun: Boolean(qemuBinary && ovmfCodePath),
  };
}

// ---------------------------------------------------------------------------
// Shared GPT Validator (14-Partition A/B Layout)
// ---------------------------------------------------------------------------

function validate14PartitionGpt(
  expected: GptPartitionSpec[],
  actual: Array<{
    number: number;
    name: string;
    firstLba: number;
    sectors: number;
    guid?: string;
    typeGuid?: string;
  }>,
  requireGuids: boolean,
): void {
  if (!Array.isArray(actual) || actual.length !== expected.length) {
    throw new P5AcceptanceError(
      "ERR_GPT_LAYOUT_MISMATCH",
      `Expected exactly ${expected.length} A/B GPT partitions, got ${Array.isArray(actual) ? actual.length : "non-array"}.`,
    );
  }
  for (let i = 0; i < expected.length; i++) {
    const exp = expected[i];
    const act = actual[i];
    if (
      act.number !== exp.number ||
      act.name !== exp.name ||
      act.firstLba !== exp.firstLba ||
      act.sectors !== exp.sectors
    ) {
      throw new P5AcceptanceError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `GPT partition #${exp.number} mismatch: expected (${exp.name}, lba=${exp.firstLba}, sectors=${exp.sectors}), got (${String(act.name)}, lba=${String(act.firstLba)}, sectors=${String(act.sectors)}).`,
      );
    }
    if (requireGuids) {
      if (!act.guid || normalizeUuid(act.guid) !== normalizeUuid(exp.guid)) {
        throw new P5AcceptanceError(
          "ERR_GPT_LAYOUT_MISMATCH",
          `GPT partition #${exp.number} (${exp.name}) GUID mismatch: expected ${exp.guid}, got ${String(act.guid ?? "<missing>")}.`,
        );
      }
      if (!act.typeGuid || normalizeUuid(act.typeGuid) !== normalizeUuid(exp.typeGuid)) {
        throw new P5AcceptanceError(
          "ERR_GPT_LAYOUT_MISMATCH",
          `GPT partition #${exp.number} (${exp.name}) typeGuid mismatch: expected ${exp.typeGuid}, got ${String(act.typeGuid ?? "<missing>")}.`,
        );
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Mode 1: --mode qemu-mimic
// ---------------------------------------------------------------------------

export function evaluateQemuMimic(
  bundle: LoadedProfileBundle,
  receipt: QemuMimicReceiptInput | null,
  dryRun: boolean,
  hostTooling: HostQemuTooling,
): P5AcceptanceOutput {
  if (!dryRun && !receipt) {
    throw new P5AcceptanceError(
      "ERR_QEMU_MIMIC_SPEC_MISMATCH",
      "qemu-mimic mode requires either --dry-run or --receipt <path>.",
    );
  }

  let receiptValidated = false;
  let bootMarkerCount = 0;
  let gptPartitionCountValidated = bundle.hardware.storage.gpt.partitions.length;

  if (receipt) {
    assertNoOtehonFallback(receipt);
    assertNoLinuxVmPremise(receipt);
    assertLogicalSector512e(receipt.storage?.logicalSectorBytes, "qemu-mimic receipt");

    if (receipt.machine !== "q35") {
      throw new P5AcceptanceError(
        "ERR_QEMU_MIMIC_SPEC_MISMATCH",
        `qemu-mimic requires machine='q35', got ${String(receipt.machine)}.`,
      );
    }
    if (receipt.firmware !== "OVMF") {
      throw new P5AcceptanceError(
        "ERR_QEMU_MIMIC_SPEC_MISMATCH",
        `qemu-mimic requires firmware='OVMF', got ${String(receipt.firmware)}.`,
      );
    }
    if (receipt.storage?.device !== "nvme") {
      throw new P5AcceptanceError(
        "ERR_QEMU_MIMIC_SPEC_MISMATCH",
        `qemu-mimic requires storage.device='nvme', got ${String(receipt.storage?.device)}.`,
      );
    }
    if (receipt.nic !== "e1000e") {
      throw new P5AcceptanceError(
        "ERR_QEMU_MIMIC_SPEC_MISMATCH",
        `qemu-mimic requires nic='e1000e', got ${String(receipt.nic)}.`,
      );
    }
    if (receipt.display !== "gop") {
      throw new P5AcceptanceError(
        "ERR_QEMU_MIMIC_SPEC_MISMATCH",
        `qemu-mimic requires display='gop', got ${String(receipt.display)}.`,
      );
    }
    if (receipt.storage.gptPartitions) {
      validate14PartitionGpt(
        bundle.hardware.storage.gpt.partitions,
        receipt.storage.gptPartitions,
        false,
      );
      gptPartitionCountValidated = receipt.storage.gptPartitions.length;
    }
    bootMarkerCount = Array.isArray(receipt.bootMarkers) ? receipt.bootMarkers.length : 0;
    receiptValidated = true;
  }

  const qemuLaunchCommandPlan = [
    hostTooling.qemuBinary ?? "qemu-system-x86_64",
    "-machine",
    "q35",
    "-drive",
    `if=pflash,format=raw,readonly=on,file=${hostTooling.ovmfCodePath ?? "<OVMF_CODE.fd>"}`,
    "-drive",
    "file=<nvme-512e.img>,if=none,id=nvme0,format=raw",
    "-device",
    "nvme,drive=nvme0,serial=7735HS-MIMIC,logical_block_size=512,physical_block_size=4096",
    "-netdev",
    "user,id=net0",
    "-device",
    "e1000e,netdev=net0",
    "-vga",
    "std",
  ];

  const payload: Record<string, DagCborValue> = {
    schema: "aiueos.p5-7735hs-acceptance-receipt.v1",
    cidType: ":cid/p5-7735hs-acceptance-receipt",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-1051", "KOTOBA-1052", "KOTOBA-296"],
    mode: "qemu-mimic",
    dryRun,
    evidenceLevel: "qemu",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    profileBinding: {
      profilePath: bundle.profilePath,
      profileSha256: bundle.profileSha256,
      hardwarePath: bundle.hardwarePath,
      hardwareSha256: bundle.hardwareSha256,
    },
    invariants: {
      noAospRuntimeFallback: true,
      runtimeFallbackToLineageOs: false,
      noLinuxVmPremise: true,
      qemuNeverCountsAsPhysical: true,
      require512eLogicalSectors: true,
    },
    mimicSpec: {
      machine: "q35",
      firmware: "OVMF",
      storageDevice: "nvme",
      sectorFormat: "512e",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      nic: "e1000e",
      display: "gop",
      gptPartitionCount: gptPartitionCountValidated,
      launchPlan: qemuLaunchCommandPlan,
    },
    hostTooling: {
      qemuBinary: hostTooling.qemuBinary,
      qemuVersion: hostTooling.qemuVersion,
      ovmfCodePath: hostTooling.ovmfCodePath,
      readyForLocalQemuRun: hostTooling.readyForLocalQemuRun,
    },
    receiptValidation: {
      receiptProvided: receipt !== null,
      receiptValidated,
      bootMarkerCount,
    },
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(payload);
  return {
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-acceptance-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    mode: "qemu-mimic",
    evidenceLevel: "qemu",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    payload,
  };
}

// ---------------------------------------------------------------------------
// Mode 2: --mode cuttlefish-diff
// ---------------------------------------------------------------------------

export function evaluateCuttlefishDiff(
  bundle: LoadedProfileBundle,
  receipt: CuttlefishDiffReceiptInput | null,
  dryRun: boolean,
): P5AcceptanceOutput {
  if (!dryRun && !receipt) {
    throw new P5AcceptanceError(
      "ERR_CUTTLEFISH_ORACLE_MISMATCH",
      "cuttlefish-diff mode requires either --dry-run or --receipt <path>.",
    );
  }

  const canonicalSurfaces = bundle.profile.cuttlefishCompatSurfaces;
  const canonicalById = new Map(canonicalSurfaces.map((s) => [s.surfaceId, s]));

  let oracleOnline = false;
  let oracleHostAlias = bundle.profile.otehonOracle.oracleVm.hostAlias;
  const obsById = new Map<string, CuttlefishSurfaceObservation>();

  if (receipt) {
    assertNoOtehonFallback(receipt);
    assertNoLinuxVmPremise({
      vmKind: receipt.vmKind ?? receipt.otehonOracle?.vmKind,
      noLinuxVmPremise: receipt.noLinuxVmPremise,
    });
    assertNoLinuxVmPremise({ vmKind: receipt.otehonOracle?.vmKind });

    if (!receipt.otehonOracle || receipt.otehonOracle.vmKind !== "awai-vm-android") {
      throw new P5AcceptanceError(
        "ERR_CUTTLEFISH_ORACLE_MISMATCH",
        `cuttlefish-diff requires otehonOracle.vmKind='awai-vm-android', got ${String(receipt.otehonOracle?.vmKind)}.`,
      );
    }
    if (receipt.otehonOracle.repository !== bundle.profile.otehonOracle.repository) {
      throw new P5AcceptanceError(
        "ERR_CUTTLEFISH_ORACLE_MISMATCH",
        `Unexpected Otehon repository: expected ${bundle.profile.otehonOracle.repository}, got ${String(receipt.otehonOracle.repository)}.`,
      );
    }
    if (
      receipt.otehonOracle.lineageosVersion !== bundle.profile.otehonOracle.lineageosVersion ||
      receipt.otehonOracle.androidVersion !== bundle.profile.otehonOracle.androidVersion
    ) {
      throw new P5AcceptanceError(
        "ERR_CUTTLEFISH_ORACLE_MISMATCH",
        `Unexpected LineageOS/Android oracle version: expected ${bundle.profile.otehonOracle.lineageosVersion}/${bundle.profile.otehonOracle.androidVersion}, got ${String(receipt.otehonOracle.lineageosVersion)}/${String(receipt.otehonOracle.androidVersion)}.`,
      );
    }
    if (!Array.isArray(receipt.surfaces)) {
      throw new P5AcceptanceError(
        "ERR_CUTTLEFISH_ORACLE_MISMATCH",
        "cuttlefish-diff receipt must include a surfaces array.",
      );
    }

    oracleOnline = Boolean(receipt.otehonOracle.oracleOnline);
    oracleHostAlias = receipt.otehonOracle.hostAlias ?? oracleHostAlias;

    for (const obs of receipt.surfaces) {
      if (!canonicalById.has(obs.surfaceId)) {
        throw new P5AcceptanceError(
          "ERR_CUTTLEFISH_ORACLE_MISMATCH",
          `Unknown compatibility surfaceId=${String(obs.surfaceId)}.`,
        );
      }
      if (obsById.has(obs.surfaceId)) {
        throw new P5AcceptanceError(
          "ERR_CUTTLEFISH_ORACLE_MISMATCH",
          `Duplicate compatibility surfaceId=${obs.surfaceId}.`,
        );
      }
      const spec = canonicalById.get(obs.surfaceId)!;
      if (!Number.isInteger(obs.parityBp) || obs.parityBp < 0 || obs.parityBp > spec.weightBp) {
        throw new P5AcceptanceError(
          "ERR_CUTTLEFISH_ORACLE_MISMATCH",
          `Surface ${obs.surfaceId} parityBp=${String(obs.parityBp)} out of range [0, ${spec.weightBp}].`,
        );
      }
      if (
        obs.status !== "parity" &&
        obs.status !== "partial" &&
        obs.status !== "gap" &&
        obs.status !== "unverified"
      ) {
        throw new P5AcceptanceError(
          "ERR_CUTTLEFISH_ORACLE_MISMATCH",
          `Surface ${obs.surfaceId} has invalid status=${String(obs.status)}.`,
        );
      }
      obsById.set(obs.surfaceId, obs);
    }
  }

  const surfaceBreakdown: DagCborValue[] = [];
  let totalWeightBp = 0;
  let verifiedParityBp = 0;
  let totalGapBp = 0;
  let parityCount = 0;
  let partialCount = 0;
  let gapCount = 0;
  let unverifiedCount = 0;

  for (const spec of canonicalSurfaces) {
    totalWeightBp += spec.weightBp;
    const obs = obsById.get(spec.surfaceId);
    // KOTOBA-296: unverified = unachieved. Offline oracle cannot credit Cuttlefish parity.
    const verifiedOnCuttlefish = Boolean(obs && oracleOnline && obs.verifiedOnCuttlefish);
    const effectiveStatus: SurfaceStatus = !obs
      ? "unverified"
      : !verifiedOnCuttlefish && obs.parityBp > 0
        ? "unverified"
        : obs.status;
    const effectiveParityBp = verifiedOnCuttlefish ? obs!.parityBp : 0;
    const effectiveGapBp = spec.weightBp - effectiveParityBp;

    verifiedParityBp += effectiveParityBp;
    totalGapBp += effectiveGapBp;

    if (effectiveStatus === "parity") parityCount += 1;
    else if (effectiveStatus === "partial") partialCount += 1;
    else if (effectiveStatus === "gap") gapCount += 1;
    else unverifiedCount += 1;

    surfaceBreakdown.push({
      surfaceId: spec.surfaceId,
      layer: spec.layer,
      name: spec.name,
      weightBp: spec.weightBp,
      status: effectiveStatus,
      parityBp: effectiveParityBp,
      gapBp: effectiveGapBp,
      verifiedOnCuttlefish,
      gapKind:
        obs?.gapKind ??
        (effectiveGapBp === 0 ? null : verifiedOnCuttlefish ? "compat-gap" : "unverified-on-cuttlefish"),
      otehonOracleRef: spec.otehonOracleRef,
    });
  }

  const parityPct = Number(((verifiedParityBp / totalWeightBp) * 100).toFixed(2));
  const gapPct = Number(((totalGapBp / totalWeightBp) * 100).toFixed(2));

  const payload: Record<string, DagCborValue> = {
    schema: "aiueos.p5-7735hs-acceptance-receipt.v1",
    cidType: ":cid/p5-7735hs-acceptance-receipt",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1051", "KOTOBA-1052", "KOTOBA-296"],
    mode: "cuttlefish-diff",
    dryRun,
    evidenceLevel: "cuttlefish-oracle",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    profileBinding: {
      profilePath: bundle.profilePath,
      profileSha256: bundle.profileSha256,
      hardwarePath: bundle.hardwarePath,
      hardwareSha256: bundle.hardwareSha256,
    },
    invariants: {
      noAospRuntimeFallback: true,
      runtimeFallbackToLineageOs: false,
      noLinuxVmPremise: true,
      cuttlefishNeverCountsAsPhysical: true,
      unverifiedEqualsUnachieved: true,
    },
    oracleContext: {
      repository: bundle.profile.otehonOracle.repository,
      lineageosVersion: bundle.profile.otehonOracle.lineageosVersion,
      androidVersion: bundle.profile.otehonOracle.androidVersion,
      manifestCommit: bundle.profile.otehonOracle.manifestCommit,
      projectCount: bundle.profile.otehonOracle.projectCount,
      vmKind: "awai-vm-android",
      hostAlias: oracleHostAlias,
      oracleOnline,
    },
    surfaceSummary: {
      surfaceCount: canonicalSurfaces.length,
      totalWeightBp,
      verifiedParityBp,
      gapBp: totalGapBp,
      parityPct,
      gapPct,
      counts: {
        parity: parityCount,
        partial: partialCount,
        gap: gapCount,
        unverified: unverifiedCount,
      },
    },
    surfaces: surfaceBreakdown,
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(payload);
  return {
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-acceptance-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    mode: "cuttlefish-diff",
    evidenceLevel: "cuttlefish-oracle",
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    payload,
  };
}

// ---------------------------------------------------------------------------
// Mode 3: --mode physical-p5-verify
// ---------------------------------------------------------------------------

function evidenceLevelRank(level: string): number {
  switch (level) {
    case "none":
      return 0;
    case "design":
      return 1;
    case "qemu":
      return 2;
    case "cuttlefish-oracle":
      return 2;
    case "device":
      return 3;
    case "release":
      return 4;
    default:
      return -1;
  }
}

export function evaluatePhysicalP5Verify(
  bundle: LoadedProfileBundle,
  receipt: PhysicalP5ReceiptInput | null,
): P5AcceptanceOutput {
  if (!receipt) {
    throw new P5AcceptanceError(
      "ERR_PHYSICAL_RECEIPT_REQUIRED",
      "physical-p5-verify requires --receipt <path> containing real physical 7735HS hardware evidence and third-party readback (KOTOBA-1036 / KOTOBA-296: unverified = unachieved).",
    );
  }

  // 1. Otehon non-fallback & no Linux guest VM premise
  assertNoOtehonFallback(receipt);
  assertNoLinuxVmPremise(receipt);

  // 2. KOTOBA-296 Anti-Conflation Gate: reject qemu / cuttlefish / non-physical receipts
  if (receipt.evidenceLevel !== "device" && receipt.evidenceLevel !== "release") {
    throw new P5AcceptanceError(
      "ERR_EVIDENCE_CONFLATION",
      `Rejected receipt with evidenceLevel=${String(receipt.evidenceLevel)} in physical-p5-verify; only 'device' or 'release' physical evidence is permitted (KOTOBA-296 anti-conflation).`,
    );
  }
  if (receipt.targetKind !== "physical-hardware") {
    throw new P5AcceptanceError(
      "ERR_EVIDENCE_CONFLATION",
      `Rejected receipt with targetKind=${String(receipt.targetKind)} in physical-p5-verify; expected 'physical-hardware' (KOTOBA-296 anti-conflation).`,
    );
  }
  if (!receipt.hardware || !receipt.hardware.cpuid) {
    throw new P5AcceptanceError(
      "ERR_CPUID_MISMATCH",
      "physical-p5-verify receipt missing hardware.cpuid attestation.",
    );
  }
  if (receipt.hardware.cpuid.hypervisorPresent !== false) {
    throw new P5AcceptanceError(
      "ERR_EVIDENCE_CONFLATION",
      "CPUID hypervisorPresent must be false on physical 7735HS hardware; virtualized receipts are rejected fail-closed.",
    );
  }

  // 3. Exact 7735HS CPUID & SMBIOS UUID check
  const expCpu = bundle.hardware.cpu;
  const actCpuid = receipt.hardware.cpuid;
  if (
    actCpuid.vendor !== expCpu.vendor ||
    actCpuid.family !== expCpu.cpuid.family ||
    actCpuid.model !== expCpu.cpuid.model ||
    actCpuid.cores !== expCpu.cores ||
    actCpuid.threads !== expCpu.threads
  ) {
    throw new P5AcceptanceError(
      "ERR_CPUID_MISMATCH",
      `CPUID mismatch: expected ${expCpu.vendor} family=${expCpu.cpuid.family} model=${expCpu.cpuid.model} ${expCpu.cores}C/${expCpu.threads}T, got ${String(actCpuid.vendor)} family=${String(actCpuid.family)} model=${String(actCpuid.model)} ${String(actCpuid.cores)}C/${String(actCpuid.threads)}T.`,
    );
  }

  if (
    !receipt.hardware.smbiosUuid ||
    normalizeUuid(receipt.hardware.smbiosUuid) !== normalizeUuid(bundle.hardware.identity.smbiosUuid)
  ) {
    throw new P5AcceptanceError(
      "ERR_SMBIOS_UUID_MISMATCH",
      `SMBIOS UUID mismatch: expected ${bundle.hardware.identity.smbiosUuid}, got ${String(receipt.hardware.smbiosUuid ?? "<missing>")}.`,
    );
  }

  // 4. Strict 512e logical sector enforcement + exact 256 GB disk size + 14-part A/B GPT
  assertLogicalSector512e(receipt.hardware.storage?.logicalSectorBytes, "physical-p5-verify");
  if (receipt.hardware.storage.diskBytes !== bundle.hardware.storage.diskBytes) {
    throw new P5AcceptanceError(
      "ERR_DISK_SIZE_MISMATCH",
      `NVMe diskBytes mismatch: expected ${bundle.hardware.storage.diskBytes}, got ${String(receipt.hardware.storage.diskBytes)}.`,
    );
  }
  if (
    !receipt.hardware.storage.gpt?.diskGuid ||
    normalizeUuid(receipt.hardware.storage.gpt.diskGuid) !==
      normalizeUuid(bundle.hardware.storage.gpt.diskGuid)
  ) {
    throw new P5AcceptanceError(
      "ERR_GPT_LAYOUT_MISMATCH",
      `GPT diskGuid mismatch: expected ${bundle.hardware.storage.gpt.diskGuid}, got ${String(receipt.hardware.storage.gpt?.diskGuid ?? "<missing>")}.`,
    );
  }
  validate14PartitionGpt(
    bundle.hardware.storage.gpt.partitions,
    receipt.hardware.storage.gpt.partitions,
    true,
  );

  // 5. Radeon 680M Yellow Carp 12 firmware blobs, UEFI Secure Boot keys, and NIC driver
  const loadedBlobs = new Set(receipt.hardware.gpu?.loadedFirmwareBlobs ?? []);
  const missingBlobs = bundle.hardware.gpu.yellowCarpFirmwareBlobs
    .map((b) => b.path)
    .filter((p) => !loadedBlobs.has(p));
  if (missingBlobs.length > 0) {
    throw new P5AcceptanceError(
      "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
      `Missing Radeon 680M Yellow Carp firmware blobs (${missingBlobs.length}/12 missing): ${missingBlobs.join(", ")}.`,
    );
  }

  const enrolledKeys = new Set(receipt.hardware.firmware?.enrolledKeys ?? []);
  const missingKeys = REQUIRED_SECURE_BOOT_KEYS.filter((k) => !enrolledKeys.has(k));
  if (
    receipt.hardware.firmware?.uefi !== true ||
    receipt.hardware.firmware?.secureBootEnabled !== true ||
    missingKeys.length > 0
  ) {
    throw new P5AcceptanceError(
      "ERR_SECURE_BOOT_KEY_MISMATCH",
      `UEFI Secure Boot check failed (uefi=${String(receipt.hardware.firmware?.uefi)}, enabled=${String(receipt.hardware.firmware?.secureBootEnabled)}, missingKeys=${missingKeys.join(",") || "none"}).`,
    );
  }

  if (!ALLOWED_PHYSICAL_NIC_DRIVERS.has(receipt.hardware.network?.nicDriver)) {
    throw new P5AcceptanceError(
      "ERR_NIC_DRIVER_UNSUPPORTED",
      `Unsupported physical NIC driver '${String(receipt.hardware.network?.nicDriver)}'; expected one of r8169, e1000e, igc.`,
    );
  }

  // 6. All 55 ChromeOS-grade Scorecard v1 rows + weights summing strictly to 100
  const rows = receipt.scorecard?.rows;
  if (!Array.isArray(rows)) {
    throw new P5AcceptanceError(
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      "physical-p5-verify receipt missing scorecard.rows array.",
    );
  }

  const weightSum = rows.reduce((sum, r) => sum + (typeof r.weight === "number" ? r.weight : 0), 0);
  if (weightSum !== 100) {
    throw new P5AcceptanceError(
      "ERR_SCORECARD_WEIGHT_SUM",
      `ChromeOS-grade scorecard weights must sum strictly to 100; got ${weightSum}.`,
    );
  }

  const canonicalRows = bundle.profile.scorecardV1.rows;
  if (rows.length !== canonicalRows.length) {
    throw new P5AcceptanceError(
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      `ChromeOS-grade scorecard v1 requires exactly ${canonicalRows.length} rows; got ${rows.length}.`,
    );
  }

  const observedById = new Map<string, PhysicalScorecardRowObservation>();
  for (const row of rows) {
    if (observedById.has(row.id)) {
      throw new P5AcceptanceError(
        "ERR_SCORECARD_ROWS_INCOMPLETE",
        `Duplicate scorecard row id=${row.id}.`,
      );
    }
    observedById.set(row.id, row);
  }

  let physicalScorePct = 0;
  let passRowCount = 0;
  let partialRowCount = 0;
  let noneRowCount = 0;
  const categoryTotals: Record<string, { weight: number; achieved: number }> = {};

  for (const canonical of canonicalRows) {
    const obs = observedById.get(canonical.id);
    if (!obs) {
      throw new P5AcceptanceError(
        "ERR_SCORECARD_ROWS_INCOMPLETE",
        `Missing required ChromeOS-grade scorecard row ${canonical.id} (${canonical.title}).`,
      );
    }
    if (obs.weight !== canonical.weight) {
      throw new P5AcceptanceError(
        "ERR_SCORECARD_WEIGHT_SUM",
        `Row ${canonical.id} weight mismatch: expected ${canonical.weight}, got ${obs.weight}.`,
      );
    }
    if (obs.status !== "pass" && obs.status !== "partial" && obs.status !== "none") {
      throw new P5AcceptanceError(
        "ERR_SCORECARD_ROW_INVALID",
        `Row ${canonical.id} has invalid status=${String(obs.status)}.`,
      );
    }
    if (evidenceLevelRank(obs.rowEvidenceLevel) < 0) {
      throw new P5AcceptanceError(
        "ERR_SCORECARD_ROW_INVALID",
        `Row ${canonical.id} has invalid rowEvidenceLevel=${String(obs.rowEvidenceLevel)}.`,
      );
    }

    if (!categoryTotals[canonical.category]) {
      categoryTotals[canonical.category] = { weight: 0, achieved: 0 };
    }
    categoryTotals[canonical.category].weight += canonical.weight;

    const meetsLevel =
      evidenceLevelRank(obs.rowEvidenceLevel) >= evidenceLevelRank(canonical.requiredLevel);
    const hasEvidenceRef = typeof obs.evidenceRef === "string" && obs.evidenceRef.trim().length > 0;

    if (obs.status === "pass" && meetsLevel && hasEvidenceRef) {
      physicalScorePct += canonical.weight;
      categoryTotals[canonical.category].achieved += canonical.weight;
      passRowCount += 1;
    } else if (obs.status === "partial") {
      partialRowCount += 1;
    } else {
      noneRowCount += 1;
    }
  }

  // 7. Third-Party Readback Attestation & Digest Verification (KOTOBA-1036)
  const readback = receipt.thirdPartyReadback;
  if (
    !readback ||
    readback.verified !== true ||
    typeof readback.executorId !== "string" ||
    readback.executorId.trim().length === 0 ||
    typeof readback.verifierId !== "string" ||
    readback.verifierId.trim().length === 0 ||
    typeof readback.verifiedAt !== "string" ||
    readback.verifiedAt.trim().length === 0 ||
    typeof readback.receiptDigestSha256 !== "string" ||
    !/^[0-9a-f]{64}$/i.test(readback.receiptDigestSha256)
  ) {
    throw new P5AcceptanceError(
      "ERR_THIRD_PARTY_READBACK_REQUIRED",
      "KOTOBA-1036 requires a verified thirdPartyReadback attestation with executorId, verifierId, verified=true, verifiedAt, and 64-hex receiptDigestSha256.",
    );
  }
  if (readback.verifierId.trim().toLowerCase() === readback.executorId.trim().toLowerCase()) {
    throw new P5AcceptanceError(
      "ERR_THIRD_PARTY_SELF_ATTESTATION",
      `Third-party readback must be performed by someone other than the executor (executorId=${readback.executorId}, verifierId=${readback.verifierId}).`,
    );
  }

  const expectedDigest = computePhysicalEvidenceDigest(receipt.hardware, receipt.scorecard);
  if (readback.receiptDigestSha256.toLowerCase() !== expectedDigest.toLowerCase()) {
    throw new P5AcceptanceError(
      "ERR_THIRD_PARTY_DIGEST_MISMATCH",
      `Third-party readback digest mismatch: expected ${expectedDigest}, got ${readback.receiptDigestSha256}.`,
    );
  }

  const evidenceLevel: EvidenceLevel = receipt.evidenceLevel;
  const payload: Record<string, DagCborValue> = {
    schema: "aiueos.p5-7735hs-acceptance-receipt.v1",
    cidType: ":cid/p5-7735hs-acceptance-receipt",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-296"],
    mode: "physical-p5-verify",
    evidenceLevel,
    physicalScorePct,
    physicalAcceptanceClaimed: true,
    profileBinding: {
      profilePath: bundle.profilePath,
      profileSha256: bundle.profileSha256,
      hardwarePath: bundle.hardwarePath,
      hardwareSha256: bundle.hardwareSha256,
    },
    invariants: {
      noAospRuntimeFallback: true,
      runtimeFallbackToLineageOs: false,
      noLinuxVmPremise: true,
      antiConflationVerified: true,
      sector512eVerified: true,
      thirdPartyReadbackVerified: true,
    },
    hardwareCheck: {
      deviceId: bundle.hardware.deviceId,
      smbiosUuid: normalizeUuid(receipt.hardware.smbiosUuid),
      cpuModel: bundle.hardware.cpu.modelName,
      cpuidVerified: true,
      hypervisorPresent: false,
      diskBytes: receipt.hardware.storage.diskBytes,
      logicalSectorBytes: 512,
      gptPartitionCount: 14,
      yellowCarpBlobCount: 12,
      nicDriver: receipt.hardware.network.nicDriver,
      uefiSecureBootKeysVerified: [...REQUIRED_SECURE_BOOT_KEYS],
    },
    scorecardSummary: {
      rowCount: canonicalRows.length,
      weightSum,
      physicalScorePct,
      passRowCount,
      partialRowCount,
      noneRowCount,
      categories: categoryTotals,
    },
    thirdPartyReadbackCheck: {
      executorId: readback.executorId,
      verifierId: readback.verifierId,
      verifiedAt: readback.verifiedAt,
      evidenceDigestSha256: expectedDigest,
      digestMatched: true,
    },
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(payload);
  return {
    receiptCid: cid,
    receiptCidType: ":cid/p5-7735hs-acceptance-receipt",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    mode: "physical-p5-verify",
    evidenceLevel,
    physicalScorePct,
    physicalAcceptanceClaimed: true,
    payload,
  };
}

// ---------------------------------------------------------------------------
// Top-Level Runner & CLI Entrypoint
// ---------------------------------------------------------------------------

export function runP5AcceptHarness(
  argv: string[],
  options: HarnessRunOptions = {},
): P5AcceptanceOutput {
  const cli = parseCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);

  let receiptJson: unknown = null;
  if (cli.receiptPath) {
    const raw = readFileSync(resolve(cli.receiptPath), "utf8");
    receiptJson = JSON.parse(raw);
  }

  let output: P5AcceptanceOutput;
  if (cli.mode === "qemu-mimic") {
    const tooling = (options.detectQemuFn ?? detectHostQemuTooling)();
    output = evaluateQemuMimic(
      bundle,
      receiptJson as QemuMimicReceiptInput | null,
      cli.dryRun,
      tooling,
    );
  } else if (cli.mode === "cuttlefish-diff") {
    output = evaluateCuttlefishDiff(
      bundle,
      receiptJson as CuttlefishDiffReceiptInput | null,
      cli.dryRun,
    );
  } else {
    output = evaluatePhysicalP5Verify(bundle, receiptJson as PhysicalP5ReceiptInput | null);
  }

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, `${JSON.stringify(output, null, 2)}\n`, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const output = runP5AcceptHarness(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
  } catch (err) {
    if (err instanceof P5AcceptanceError) {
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
