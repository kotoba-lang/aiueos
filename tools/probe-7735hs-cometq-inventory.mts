import { createHash } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import {
  build7735hsP5Manifest,
  EXPECTED_LOGICAL_SECTOR_BYTES,
  EXPECTED_PHYSICAL_SECTOR_BYTES,
} from "./build-7735hs-p5-manifest.mts";
import {
  assertLogicalSector512e,
  assertNoLinuxVmPremise,
  assertNoOtehonFallback,
  loadAndValidateDistributionProfile,
} from "./p5-7735hs-accept.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";

// ---------------------------------------------------------------------------
// Constants & Fail-Closed Error Class
// ---------------------------------------------------------------------------

export const COMETQ_INVENTORY_RECEIPT_SCHEMA =
  "aiueos.7735hs-cometq-inventory-preflight.v1" as const;
export const COMETQ_INVENTORY_RECEIPT_CID_TYPE =
  ":cid/p5-7735hs-cometq-inventory-receipt" as const;

export const COMETQ_OWNER_INVENTORY_INPUT_SCHEMA =
  "aiueos.7735hs-cometq-owner-inventory.v1" as const;
export const COMETQ_OWNER_INVENTORY_TEMPLATE_REL =
  "docs/schemas/7735hs-cometq-owner-inventory.template.json" as const;
export const COMETQ_OWNER_INVENTORY_SCHEMA_REL =
  "docs/schemas/7735hs-cometq-owner-inventory.schema.json" as const;
export const COMETQ_OWNER_INVENTORY_REQUIRED_10_FIELDS = [
  "compatibilityVerified",
  "imageSha256",
  "rollbackPathVerified",
  "targetDeviceConfirmed",
  "inventory.inventoryId",
  "inventory.inventoriedAt",
  "inventory.serialSha256",
  "observed.serialSha256",
  "inventory.imageSha256",
  "observed.imageSha256",
] as const;

export interface CometQOwnerChecklistItem {
  field: (typeof COMETQ_OWNER_INVENTORY_REQUIRED_10_FIELDS)[number];
  jsonPointer: string;
  expectedFormat: string;
  measurementProcedureReadOnly: string;
  failClosedCode: string;
}

export interface CometQOwnerInventoryFile {
  schema: typeof COMETQ_OWNER_INVENTORY_INPUT_SCHEMA;
  operation: "os-flash";
  deviceClass: typeof EXPECTED_7735HS_DEVICE_CLASS;
  deviceRegistryId: string;
  registeredOwnedDevice: true;
  smbiosUuid: string;
  compatibilityVerified: boolean;
  imageSha256: string | null;
  logicalSectorBytes: 512;
  vmKind: "awai-vm-android";
  stopConditionsDefined: true;
  stopConditions: string[];
  rollbackPathVerified: boolean;
  targetDeviceConfirmed: boolean;
  permanentHardwareStateChange: false;
  personalDataRecorded: false;
  secretsLogged: false;
  mutatesPort8788: false;
  touchesGftd: false;
  observedAt: string | null;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
  deviceAccess: {
    channel: "comet-q" | "lab-lan";
    onLabLan?: boolean;
    inventory: DeviceInventoryRecord;
    observed: DeviceIdentity;
    observedAt: string | null;
    secretsLogged: false;
    mutatesPort8788: false;
    touchesGftd: false;
  };
  ownerChecklist: CometQOwnerChecklistItem[];
}

export const OWNER_GATES_SCOPE = "codex:I-1-owner-gates" as const;
export const OWNER_GATES_POLICY_VERSION = "2026-12-16.2" as const;
export const OWNER_GATES_MAX_AGE_MS = 1_800_000 as const; // 30 minutes

export const COMETQ_DEFAULT_HOSTNAME = "glkvm.local" as const;
export const COMETQ_DEFAULT_IP = "192.168.1.34" as const;
export const COMETQ_READONLY_TCP_PORTS = [443, 80] as const;

export const EXPECTED_7735HS_DEVICE_CLASS = "pc-7735hs-awai-os" as const;
export const EXPECTED_7735HS_DEVICE_ID = "7735hs-shipment-1" as const;
export const EXPECTED_7735HS_ABI = "x86_64" as const;

export const OWNED_DEVICE_CLASSES: ReadonlySet<string> = new Set([
  "gad-baremetal-kvm",
  "pc-7735hs-awai-os",
  "registered-android-device",
]);
export const DEVICE_ABIS: ReadonlySet<string> = new Set([
  "arm64-v8a",
  "armeabi-v7a",
  "x86_64",
  "x86",
  "riscv64",
]);

const ISO_8601_WITH_TZ =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CIDV1_BASE32_REGEX = /^bafyrei[a-z2-7]{52}$/;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];
const FORBIDDEN_DIRECT_HOST_TOKENS = ["7735hs-609d34", "10.10.10.99", "awai-3612-v2-transition"];
const FORBIDDEN_PHYSICAL_ADB_TOKENS = [
  "adb-lxymqr720265220",
  "lineage_generic_x86_64",
  "model:mq",
];

const DESTRUCTIVE_CLI_FLAGS = [
  "--flash",
  "--os-flash",
  "--write-nvme",
  "--kvm-input",
  "--hid-inject",
  "--ssh-mutate",
] as const;

export class CometQInventoryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "CometQInventoryError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Interfaces (Node 26 native erasable TypeScript — no enum/namespace)
// ---------------------------------------------------------------------------

export type OwnerGateDecision = "agent-autonomous-execute" | "fail-closed-block";

export type PreFlightInventoryStatus =
  | "preflight-admissible-proposal-only"
  | "blocked-unverified-inventory";

export interface DeviceIdentity {
  serialSha256: string | null;
  abi: string | null;
  imageSha256: string | null;
}

export interface DeviceInventoryRecord extends DeviceIdentity {
  inventoryId: string | null;
  inventoriedAt: string | null;
}

export interface DeviceAccessRule8Input {
  channel: "comet-q" | "lab-lan";
  onLabLan?: boolean;
  inventory?: DeviceInventoryRecord;
  observed?: DeviceIdentity;
  observedAt: string;
  secretsLogged: boolean;
  mutatesPort8788: boolean;
  touchesGftd: boolean;
}

export interface Owned7735hsRule1PreFlightInput {
  operation: "runtime-verification" | "device-acceptance" | "os-flash";
  deviceClass: string;
  deviceRegistryId: string;
  registeredOwnedDevice: boolean;
  compatibilityVerified: boolean;
  imageSha256: string | null;
  logicalSectorBytes: number;
  vmKind: string;
  stopConditionsDefined: boolean;
  stopConditions: string[];
  rollbackPathVerified: boolean;
  targetDeviceConfirmed: boolean;
  permanentHardwareStateChange: boolean;
  personalDataRecorded: boolean;
  secretsLogged: boolean;
  mutatesPort8788: boolean;
  touchesGftd: boolean;
  observedAt: string;
  deviceAccess: DeviceAccessRule8Input;
}

export interface Rule8EvaluationResult {
  rule: "device-access-channel";
  decision: OwnerGateDecision;
  blockCodes: string[];
  blockReasons: string[];
  missingOrUnverifiedFields: string[];
  digest: string;
}

export interface Rule1And8PreFlightEvaluation {
  schema: "owner-gate-decision.v1";
  scope: typeof OWNER_GATES_SCOPE;
  version: typeof OWNER_GATES_POLICY_VERSION;
  linearKeys: readonly ["KOTOBA-296", "KOTOBA-1036"];
  decision: OwnerGateDecision;
  rule1Decision: OwnerGateDecision;
  rule8Decision: OwnerGateDecision;
  admissibleForPhysicalFlash: boolean;
  status: PreFlightInventoryStatus;
  missingOrUnverifiedFields: string[];
  blockCodes: string[];
  blockReasons: string[];
  evaluatedAt: string;
  digest: string;
  rule8Digest: string;
  authority: "assessment-only";
  proposalOnly: true;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface TcpPortReachabilityProbe {
  host: string;
  port: number;
  reachable: boolean;
  latencyMs: number | null;
  reason: string | null;
}

export interface CometQNetworkReachabilitySnapshot {
  probeExecuted: boolean;
  nonDestructiveTcpConnectOnly: true;
  hostname: string;
  fallbackIp: string;
  dnsLookup: {
    resolvedAddress: string | null;
    error: string | null;
  };
  tcpProbes: TcpPortReachabilityProbe[];
  anyEndpointReachable: boolean;
  observedAt: string;
}

export interface AuthoritativeLocalHardwareAnchor {
  profilePath: string;
  hardwarePath: string;
  deviceId: string;
  smbiosUuid: string;
  expectedAbi: string;
  diskBytes: number;
  sectorFormat: "512e";
  logicalSectorBytes: 512;
  physicalSectorBytes: 4096;
  reject4Kn: true;
  gptPartitionCount: number;
  physicalAcceptanceStatus: "unverified";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
}

export interface InventoryPreFlightSelfCheck {
  checkId: string;
  expectedDecision: OwnerGateDecision;
  expectedStatus: PreFlightInventoryStatus;
  expectedAdmissible: boolean;
  expectedBlockCode: string | null;
  actualDecision: OwnerGateDecision;
  actualStatus: PreFlightInventoryStatus;
  actualAdmissible: boolean;
  actualBlockCodes: string[];
  passed: true;
}

export interface CometQInventoryPreFlightPayload {
  schema: typeof COMETQ_INVENTORY_RECEIPT_SCHEMA;
  cidType: typeof COMETQ_INVENTORY_RECEIPT_CID_TYPE;
  mode: "dry-run" | "live-readonly";
  evidenceLevel: "pre-hardware-inventory-preflight";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  requiresOwnerPhysicalGate: true;
  admissibleForPhysicalFlash: boolean;
  status: PreFlightInventoryStatus;
  vmKind: "awai-vm-android";
  noAospRuntimeFallback: true;
  runtimeFallbackToLineageOs: false;
  noLinuxVmPremise: true;
  logicalSectorBytes: 512;
  physicalSectorBytes: 4096;
  reject4Kn: true;
  zeroNvmeWritesConfirmed: true;
  zeroOsFlashingConfirmed: true;
  zeroSecretReadsConfirmed: true;
  zeroPrivateKeyMaterialConfirmed: true;
  forbiddenTokensAbsent: true;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  policyRefs: string[];
  crossVerification: {
    manifestCid: string;
    profileSha256: string;
    hardwareSha256: string;
  };
  authoritativeLocalHardwareAnchor: AuthoritativeLocalHardwareAnchor;
  networkReachability: CometQNetworkReachabilitySnapshot;
  liveEvaluation: {
    ruleInput: Owned7735hsRule1PreFlightInput;
    evaluation: Rule1And8PreFlightEvaluation;
  };
  selfChecks: {
    allPassed: true;
    count: number;
    checks: InventoryPreFlightSelfCheck[];
  };
  summary: {
    preflightId: "7735hs-cometq-inventory";
    admissibleForPhysicalFlash: boolean;
    status: PreFlightInventoryStatus;
    cometQReachable: boolean;
    missingOrUnverifiedFieldCount: number;
    missingOrUnverifiedFields: string[];
    selfCheckCount: number;
    zeroNvmeWritesConfirmed: true;
    zeroOsFlashingConfirmed: true;
    zeroSecretReadsConfirmed: true;
    zeroPrivateKeyMaterialConfirmed: true;
    physicalScorePct: 0;
    strictHardwareVerified: false;
    requiresOwnerPhysicalGate: true;
  };
  note: string;
}

export interface CometQInventoryReceiptOutput extends CometQInventoryPreFlightPayload {
  receiptCid: string;
  receiptCidType: typeof COMETQ_INVENTORY_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

export type CometQProbeFn = (input: {
  hostname: string;
  fallbackIp: string;
  ports: readonly number[];
  now: Date;
}) => Promise<CometQNetworkReachabilitySnapshot>;

export interface RunCometQInventoryOptions {
  repoRoot?: string;
  mode?: "dry-run" | "live-readonly";
  hostname?: string;
  fallbackIp?: string;
  probeOverride?: CometQProbeFn;
  inventoryInputOverride?: Partial<Owned7735hsRule1PreFlightInput>;
  nowOverride?: Date;
  logicalSectorBytesOverride?: number;
  vmKindOverride?: string;
  requestedPhysicalScorePct?: number;
  strictHardwareVerifiedOverride?: boolean;
  requiresOwnerPhysicalGateOverride?: boolean;
}

export interface ParsedCometQCliArgs {
  mode: "dry-run" | "live-readonly";
  hostname: string;
  fallbackIp: string;
  outPath: string | null;
  verifyPath: string | null;
  inventoryFilePath: string | null;
  emitOwnerTemplate: boolean;
}

// ---------------------------------------------------------------------------
// Helpers & Fail-Closed Guards
// ---------------------------------------------------------------------------

export function stableJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .filter((k) => o[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${stableJson(o[k])}`)
    .join(",")}}`;
}

export function isSha256(v: unknown): v is string {
  return typeof v === "string" && SHA256_HEX.test(v);
}

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((tok) => lower === tok || lower.includes(tok)) ||
    lower.includes("linux")
  );
}

export function assertForbiddenTokensAbsentFromInventoryReceipt(receipt: unknown): void {
  const serialized = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  const lower = serialized.toLowerCase();
  for (const tok of FORBIDDEN_DIRECT_HOST_TOKENS) {
    if (lower.includes(tok)) {
      throw new CometQInventoryError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden protected host token (${tok}).`,
      );
    }
  }
  for (const tok of RETIRED_LINUX_VM_TOKENS) {
    if (lower.includes(tok)) {
      throw new CometQInventoryError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden retired Linux VM token (${tok}).`,
      );
    }
  }
  for (const tok of FORBIDDEN_PHYSICAL_ADB_TOKENS) {
    if (lower.includes(tok)) {
      throw new CometQInventoryError(
        "ERR_FORBIDDEN_TOKEN_IN_RECEIPT",
        `Receipt contains forbidden physical ADB device token (${tok}).`,
      );
    }
  }
  assertNoSecretMaterialInReceipt(receipt);
}

export function assertStrictPreFlightPhysicalGate(
  gate: {
    evidenceLevel?: unknown;
    physicalScorePct?: unknown;
    strictHardwareVerified?: unknown;
    physicalAcceptanceClaimed?: unknown;
    requiresOwnerPhysicalGate?: unknown;
  },
  context: string,
): void {
  if (gate.evidenceLevel === "device" || gate.evidenceLevel === "release") {
    throw new CometQInventoryError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: pre-flight inventory probe cannot emit physical evidenceLevel='${String(gate.evidenceLevel)}' (KOTOBA-296).`,
    );
  }
  if (gate.physicalScorePct !== 0) {
    throw new CometQInventoryError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalScorePct must remain strictly 0 (KOTOBA-296); got ${String(gate.physicalScorePct)}.`,
    );
  }
  if (gate.strictHardwareVerified !== false) {
    throw new CometQInventoryError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: strictHardwareVerified must remain strictly false (KOTOBA-296); got ${String(gate.strictHardwareVerified)}.`,
    );
  }
  if (gate.physicalAcceptanceClaimed !== false) {
    throw new CometQInventoryError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: physicalAcceptanceClaimed must remain strictly false (KOTOBA-296); got ${String(gate.physicalAcceptanceClaimed)}.`,
    );
  }
  if (gate.requiresOwnerPhysicalGate !== true) {
    throw new CometQInventoryError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `${context}: requiresOwnerPhysicalGate must remain strictly true (KOTOBA-296 / KOTOBA-1036); got ${String(gate.requiresOwnerPhysicalGate)}.`,
    );
  }
}

function checkFreshness(observedAt: unknown, now: Date, field = "observedAt"): {
  code: string;
  reason: string;
  missingField?: string;
} | null {
  if (typeof observedAt !== "string" || !ISO_8601_WITH_TZ.test(observedAt)) {
    return {
      code: "ERR_INVALID_TIMESTAMP",
      reason: `invalid-${field}: ISO-8601 with timezone required`,
      missingField: field,
    };
  }
  const age = now.getTime() - Date.parse(observedAt);
  if (!Number.isFinite(age)) {
    return {
      code: "ERR_INVALID_TIMESTAMP",
      reason: `invalid-${field}: unparseable`,
      missingField: field,
    };
  }
  if (age < 0) {
    return {
      code: "ERR_FUTURE_TIMESTAMP",
      reason: `future-${field}`,
      missingField: field,
    };
  }
  if (age >= OWNER_GATES_MAX_AGE_MS) {
    return {
      code: "ERR_STALE_INVENTORY_OBSERVATION",
      reason: `stale-${field}: older than 30m`,
      missingField: field,
    };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Rule (8) / Rule (16): Device Access Channel & Inventory Identity Evaluator
// ---------------------------------------------------------------------------

export function evaluateCometQDeviceAccessRule8(
  input: DeviceAccessRule8Input,
  now: Date = new Date(),
): Rule8EvaluationResult {
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
    throw new CometQInventoryError("ERR_INVALID_CLOCK", "Invalid evaluation clock.");
  }

  const blockCodes: string[] = [];
  const blockReasons: string[] = [];
  const missingOrUnverifiedFields: string[] = [];

  const pushBlock = (code: string, reason: string, missingField?: string): void => {
    if (!blockCodes.includes(code)) blockCodes.push(code);
    blockReasons.push(reason);
    if (missingField && !missingOrUnverifiedFields.includes(missingField)) {
      missingOrUnverifiedFields.push(missingField);
    }
  };

  if (!input || typeof input !== "object") {
    pushBlock(
      "ERR_DEVICE_ACCESS_MISSING",
      "device access evidence required (Comet Q or inventoried Lab LAN device)",
      "deviceAccess",
    );
  } else {
    const f = checkFreshness(input.observedAt, now, "deviceAccess.observedAt");
    if (f) pushBlock(f.code, f.reason, f.missingField);

    if (input.channel !== "comet-q" && input.channel !== "lab-lan") {
      pushBlock(
        "ERR_UNSUPPORTED_DEVICE_CHANNEL",
        `channel '${String(input.channel)}' is neither Comet Q nor Lab LAN`,
        "deviceAccess.channel",
      );
    }
    if (input.channel === "lab-lan" && input.onLabLan !== true) {
      pushBlock(
        "ERR_LAB_LAN_UNREACHABLE",
        "lab-lan: device was not reached on the Lab LAN",
        "deviceAccess.onLabLan",
      );
    }

    const inv = input.inventory;
    const obs = input.observed;

    if (
      !inv ||
      typeof inv.inventoryId !== "string" ||
      !/^[a-z0-9][a-z0-9._-]{1,63}$/.test(inv.inventoryId)
    ) {
      pushBlock(
        "ERR_INVENTORY_ID_MISSING",
        "device not inventoried (inventory id missing)",
        "inventory.inventoryId",
      );
    }
    if (
      !inv ||
      typeof inv.inventoriedAt !== "string" ||
      !ISO_8601_WITH_TZ.test(inv.inventoriedAt) ||
      Date.parse(inv.inventoriedAt) > now.getTime()
    ) {
      pushBlock(
        "ERR_INVENTORY_TIMESTAMP_INVALID",
        "inventory timestamp invalid or missing",
        "inventory.inventoriedAt",
      );
    }

    const invSerialOk = isSha256(inv?.serialSha256);
    const obsSerialOk = isSha256(obs?.serialSha256);
    if (!invSerialOk || !obsSerialOk || inv!.serialSha256 !== obs!.serialSha256) {
      if (!invSerialOk) missingOrUnverifiedFields.push("inventory.serialSha256");
      if (!obsSerialOk) missingOrUnverifiedFields.push("observed.serialSha256");
      if (invSerialOk && obsSerialOk && inv!.serialSha256 !== obs!.serialSha256) {
        missingOrUnverifiedFields.push("serialSha256-mismatch");
      }
      pushBlock("ERR_INVENTORY_SERIAL_UNVERIFIED", "serial not confirmed by the inventory");
    }

    const invAbiOk =
      typeof inv?.abi === "string" &&
      DEVICE_ABIS.has(inv.abi) &&
      inv.abi === EXPECTED_7735HS_ABI;
    const obsAbiOk =
      typeof obs?.abi === "string" &&
      DEVICE_ABIS.has(obs.abi) &&
      obs.abi === EXPECTED_7735HS_ABI;
    if (!invAbiOk || !obsAbiOk || inv!.abi !== obs!.abi) {
      if (!invAbiOk) missingOrUnverifiedFields.push("inventory.abi");
      if (!obsAbiOk) missingOrUnverifiedFields.push("observed.abi");
      if (invAbiOk && obsAbiOk && inv!.abi !== obs!.abi) {
        missingOrUnverifiedFields.push("abi-mismatch");
      }
      pushBlock(
        "ERR_INVENTORY_ABI_MISMATCH",
        `ABI=${EXPECTED_7735HS_ABI} not confirmed by the inventory`,
      );
    }

    const invImgOk = isSha256(inv?.imageSha256);
    const obsImgOk = isSha256(obs?.imageSha256);
    if (!invImgOk || !obsImgOk || inv!.imageSha256 !== obs!.imageSha256) {
      if (!invImgOk) missingOrUnverifiedFields.push("inventory.imageSha256");
      if (!obsImgOk) missingOrUnverifiedFields.push("observed.imageSha256");
      if (invImgOk && obsImgOk && inv!.imageSha256 !== obs!.imageSha256) {
        missingOrUnverifiedFields.push("imageSha256-mismatch");
      }
      pushBlock(
        "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
        "image hash not confirmed by the inventory",
      );
    }

    if (input.secretsLogged !== false) {
      pushBlock("ERR_ADR0093_SECRET_LEAK_DETECTED", "ADR-0093: secretsLogged must be false");
    }
    if (input.mutatesPort8788 !== false) {
      pushBlock("ERR_SCOPE_BOUNDARY_VIOLATION", "port-8788: mutatesPort8788 must be false");
    }
    if (input.touchesGftd === true) {
      pushBlock("ERR_SCOPE_BOUNDARY_VIOLATION", "zero *.gftd.* access");
    }
  }

  const decision: OwnerGateDecision =
    blockReasons.length > 0 ? "fail-closed-block" : "agent-autonomous-execute";
  const digest = createHash("sha256")
    .update(
      stableJson({
        scope: OWNER_GATES_SCOPE,
        version: OWNER_GATES_POLICY_VERSION,
        rule: "device-access-channel",
        input,
        decision,
        blockCodes,
        blockReasons,
      }),
    )
    .digest("hex");

  return {
    rule: "device-access-channel",
    decision,
    blockCodes,
    blockReasons,
    missingOrUnverifiedFields,
    digest,
  };
}

// ---------------------------------------------------------------------------
// Rule (1) + Rule (8): Owned 7735HS Pre-Flight Evaluator (Fail-Closed)
// ---------------------------------------------------------------------------

export function evaluateOwned7735hsRule1PreFlight(
  input: Owned7735hsRule1PreFlightInput,
  now: Date = new Date(),
): Rule1And8PreFlightEvaluation {
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
    throw new CometQInventoryError("ERR_INVALID_CLOCK", "Invalid evaluation clock.");
  }

  const blockCodes: string[] = [];
  const blockReasons: string[] = [];
  const missingOrUnverifiedFields: string[] = [];

  const pushBlock = (code: string, reason: string, missingField?: string): void => {
    if (!blockCodes.includes(code)) blockCodes.push(code);
    blockReasons.push(reason);
    if (missingField && !missingOrUnverifiedFields.includes(missingField)) {
      missingOrUnverifiedFields.push(missingField);
    }
  };

  const f = checkFreshness(input.observedAt, now, "observedAt");
  if (f) pushBlock(f.code, f.reason, f.missingField);

  if (
    !OWNED_DEVICE_CLASSES.has(input.deviceClass) ||
    input.deviceClass !== EXPECTED_7735HS_DEVICE_CLASS
  ) {
    pushBlock(
      "ERR_DEVICE_CLASS_MISMATCH",
      `expected deviceClass='${EXPECTED_7735HS_DEVICE_CLASS}', got '${input.deviceClass}'`,
      "deviceClass",
    );
  }
  if (input.registeredOwnedDevice !== true) {
    pushBlock(
      "ERR_DEVICE_NOT_REGISTERED",
      "device-not-registered: only registered owned devices are covered by standing approval",
      "registeredOwnedDevice",
    );
  }
  if (
    typeof input.deviceRegistryId !== "string" ||
    !/^[a-z0-9][a-z0-9._-]{1,63}$/.test(input.deviceRegistryId)
  ) {
    pushBlock("ERR_INVALID_DEVICE_REGISTRY_ID", "invalid-device-registry-id", "deviceRegistryId");
  }
  if (input.compatibilityVerified !== true) {
    pushBlock(
      "ERR_DEVICE_COMPATIBILITY_UNVERIFIED",
      "device-compatibility-unverified",
      "compatibilityVerified",
    );
  }

  if (input.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    pushBlock(
      "ERR_SECTOR_SIZE_NOT_512E",
      `4Kn/non-512e sector geometry refused fail-closed: logicalSectorBytes=${String(input.logicalSectorBytes)}`,
      "logicalSectorBytes",
    );
  }
  if (input.vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(input.vmKind)) {
    pushBlock(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `ADR-0011: retired Linux VM premise refused; got vmKind='${String(input.vmKind)}'`,
      "vmKind",
    );
  }

  if (!isSha256(input.imageSha256)) {
    pushBlock(
      "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      "image-hash-missing-or-malformed",
      "imageSha256",
    );
  } else if (
    isSha256(input.deviceAccess?.inventory?.imageSha256) &&
    input.imageSha256 !== input.deviceAccess.inventory.imageSha256
  ) {
    pushBlock(
      "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      "target imageSha256 differs from inventory record",
      "imageSha256-mismatch",
    );
  }

  if (
    input.stopConditionsDefined !== true ||
    !Array.isArray(input.stopConditions) ||
    input.stopConditions.length === 0
  ) {
    pushBlock("ERR_STOP_CONDITIONS_UNDEFINED", "stop-conditions-undefined", "stopConditions");
  }

  if (!["runtime-verification", "device-acceptance", "os-flash"].includes(input.operation)) {
    pushBlock(
      "ERR_UNKNOWN_OPERATION",
      `unknown-operation: '${String(input.operation)}'`,
      "operation",
    );
  }
  if (input.operation === "os-flash") {
    if (input.rollbackPathVerified !== true) {
      pushBlock(
        "ERR_ROLLBACK_PATH_UNVERIFIED",
        "os-flash: rollback path not verified",
        "rollbackPathVerified",
      );
    }
    if (input.targetDeviceConfirmed !== true) {
      pushBlock(
        "ERR_TARGET_DEVICE_UNCONFIRMED",
        "os-flash: target device not confirmed",
        "targetDeviceConfirmed",
      );
    }
    if (input.permanentHardwareStateChange !== false) {
      pushBlock(
        "ERR_PERMANENT_HARDWARE_CHANGE_BLOCKED",
        "os-flash: permanent hardware state change (no rollback possible) or undeclared",
        "permanentHardwareStateChange",
      );
    }
  }

  if (input.personalDataRecorded !== false) {
    pushBlock(
      "ERR_PERSONAL_DATA_RECORDED",
      "personal/screen/transcript data must not be recorded",
      "personalDataRecorded",
    );
  }
  if (input.secretsLogged !== false) {
    pushBlock("ERR_ADR0093_SECRET_LEAK_DETECTED", "ADR-0093: secretsLogged must be false");
  }
  if (input.mutatesPort8788 !== false) {
    pushBlock("ERR_SCOPE_BOUNDARY_VIOLATION", "port-8788: mutatesPort8788 must be false");
  }
  if (input.touchesGftd === true) {
    pushBlock("ERR_SCOPE_BOUNDARY_VIOLATION", "zero *.gftd.* access");
  }

  const rule8 = evaluateCometQDeviceAccessRule8(input.deviceAccess, now);
  for (const code of rule8.blockCodes) {
    if (!blockCodes.includes(code)) blockCodes.push(code);
  }
  for (const reason of rule8.blockReasons) {
    blockReasons.push(`device-access: ${reason}`);
  }
  for (const mf of rule8.missingOrUnverifiedFields) {
    if (!missingOrUnverifiedFields.includes(mf)) missingOrUnverifiedFields.push(mf);
  }

  const decision: OwnerGateDecision =
    blockReasons.length > 0 ? "fail-closed-block" : "agent-autonomous-execute";
  const admissibleForPhysicalFlash = decision === "agent-autonomous-execute";
  const status: PreFlightInventoryStatus = admissibleForPhysicalFlash
    ? "preflight-admissible-proposal-only"
    : "blocked-unverified-inventory";

  const evaluatedAt = now.toISOString();
  const digest = createHash("sha256")
    .update(
      stableJson({
        scope: OWNER_GATES_SCOPE,
        version: OWNER_GATES_POLICY_VERSION,
        rule: "owned-device-verification",
        input,
        decision,
        rule8Decision: rule8.decision,
        status,
        admissibleForPhysicalFlash,
        blockCodes,
        blockReasons,
        missingOrUnverifiedFields,
        evaluatedAt,
      }),
    )
    .digest("hex");

  return {
    schema: "owner-gate-decision.v1",
    scope: OWNER_GATES_SCOPE,
    version: OWNER_GATES_POLICY_VERSION,
    linearKeys: ["KOTOBA-296", "KOTOBA-1036"],
    decision,
    rule1Decision: decision,
    rule8Decision: rule8.decision,
    admissibleForPhysicalFlash,
    status,
    missingOrUnverifiedFields,
    blockCodes,
    blockReasons,
    evaluatedAt,
    digest,
    rule8Digest: rule8.digest,
    authority: "assessment-only",
    proposalOnly: true,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Read-Only Comet Q TCP Reachability Probe (Zero Bytes Sent, Zero Credentials)
// ---------------------------------------------------------------------------

async function probeSingleTcpPort(
  host: string,
  port: number,
  timeoutMs = 1500,
): Promise<TcpPortReachabilityProbe> {
  const start = Date.now();
  return new Promise<TcpPortReachabilityProbe>((resolvePromise) => {
    const socket = createConnection({ host, port });
    let settled = false;
    const done = (reachable: boolean, reason: string | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolvePromise({
        host,
        port,
        reachable,
        latencyMs: reachable ? Math.max(0, Date.now() - start) : null,
        reason,
      });
    };

    const timer = setTimeout(() => done(false, "timeout"), timeoutMs);
    socket.on("connect", () => done(true, null));
    socket.on("error", (err: NodeJS.ErrnoException) => done(false, err.code ?? err.message));
  });
}

export async function probeLiveCometQReachability(input: {
  hostname: string;
  fallbackIp: string;
  ports: readonly number[];
  now: Date;
}): Promise<CometQNetworkReachabilitySnapshot> {
  let resolvedAddress: string | null = null;
  let dnsError: string | null = null;
  try {
    const res = await dnsLookup(input.hostname);
    resolvedAddress = res.address;
  } catch (err) {
    dnsError = err instanceof Error ? err.message : String(err);
  }

  const hostsToCheck =
    input.hostname === input.fallbackIp ? [input.hostname] : [input.hostname, input.fallbackIp];
  const probePromises: Array<Promise<TcpPortReachabilityProbe>> = [];
  for (const h of hostsToCheck) {
    for (const p of input.ports) {
      probePromises.push(probeSingleTcpPort(h, p));
    }
  }
  const tcpProbes = await Promise.all(probePromises);

  return {
    probeExecuted: true,
    nonDestructiveTcpConnectOnly: true,
    hostname: input.hostname,
    fallbackIp: input.fallbackIp,
    dnsLookup: {
      resolvedAddress,
      error: dnsError,
    },
    tcpProbes,
    anyEndpointReachable: tcpProbes.some((p) => p.reachable),
    observedAt: input.now.toISOString(),
  };
}

// ---------------------------------------------------------------------------
// Built-In Deterministic Self-Checks (Positive + All Fail-Closed Cases)
// ---------------------------------------------------------------------------

function makeValidMockInput(now: Date): Owned7735hsRule1PreFlightInput {
  const ts = now.toISOString();
  const mockSerialSha256 = "a".repeat(64);
  const mockImageSha256 = "b".repeat(64);
  return {
    operation: "os-flash",
    deviceClass: EXPECTED_7735HS_DEVICE_CLASS,
    deviceRegistryId: EXPECTED_7735HS_DEVICE_ID,
    registeredOwnedDevice: true,
    compatibilityVerified: true,
    imageSha256: mockImageSha256,
    logicalSectorBytes: 512,
    vmKind: "awai-vm-android",
    stopConditionsDefined: true,
    stopConditions: [
      "abort-if-4kn-sector-detected",
      "abort-if-serial-or-image-hash-mismatch",
      "abort-if-rollback-unverified",
    ],
    rollbackPathVerified: true,
    targetDeviceConfirmed: true,
    permanentHardwareStateChange: false,
    personalDataRecorded: false,
    secretsLogged: false,
    mutatesPort8788: false,
    touchesGftd: false,
    observedAt: ts,
    deviceAccess: {
      channel: "comet-q",
      inventory: {
        inventoryId: EXPECTED_7735HS_DEVICE_ID,
        inventoriedAt: ts,
        serialSha256: mockSerialSha256,
        abi: EXPECTED_7735HS_ABI,
        imageSha256: mockImageSha256,
      },
      observed: {
        serialSha256: mockSerialSha256,
        abi: EXPECTED_7735HS_ABI,
        imageSha256: mockImageSha256,
      },
      observedAt: ts,
      secretsLogged: false,
      mutatesPort8788: false,
      touchesGftd: false,
    },
  };
}

export function runInventoryPreFlightSelfChecks(now: Date): InventoryPreFlightSelfCheck[] {
  const cases: Array<{
    checkId: string;
    expectedDecision: OwnerGateDecision;
    expectedStatus: PreFlightInventoryStatus;
    expectedAdmissible: boolean;
    expectedBlockCode: string | null;
    mutate: (base: Owned7735hsRule1PreFlightInput) => void;
    evalClock?: Date;
  }> = [
    {
      checkId: "self-01-positive-valid-inventory-mock",
      expectedDecision: "agent-autonomous-execute",
      expectedStatus: "preflight-admissible-proposal-only",
      expectedAdmissible: true,
      expectedBlockCode: null,
      mutate: () => {},
    },
    {
      checkId: "self-02-reject-missing-serial",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      mutate: (i) => {
        i.deviceAccess.observed!.serialSha256 = null;
      },
    },
    {
      checkId: "self-03-reject-serial-mismatch",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      mutate: (i) => {
        i.deviceAccess.observed!.serialSha256 = "f".repeat(64);
      },
    },
    {
      checkId: "self-04-reject-abi-mismatch",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_INVENTORY_ABI_MISMATCH",
      mutate: (i) => {
        i.deviceAccess.observed!.abi = "arm64-v8a";
      },
    },
    {
      checkId: "self-05-reject-missing-image-hash",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      mutate: (i) => {
        i.imageSha256 = null;
        i.deviceAccess.inventory!.imageSha256 = null;
        i.deviceAccess.observed!.imageSha256 = null;
      },
    },
    {
      checkId: "self-06-reject-unverified-rollback",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_ROLLBACK_PATH_UNVERIFIED",
      mutate: (i) => {
        i.rollbackPathVerified = false;
      },
    },
    {
      checkId: "self-07-reject-undefined-stop-conditions",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_STOP_CONDITIONS_UNDEFINED",
      mutate: (i) => {
        i.stopConditionsDefined = false;
        i.stopConditions = [];
      },
    },
    {
      checkId: "self-08-reject-4kn-sector-size",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_SECTOR_SIZE_NOT_512E",
      mutate: (i) => {
        i.logicalSectorBytes = 4096;
      },
    },
    {
      checkId: "self-09-reject-retired-vm-premise",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_RETIRED_LINUX_VM_PREMISE",
      mutate: (i) => {
        i.vmKind = "awai-vm-linux";
      },
    },
    {
      checkId: "self-10-reject-stale-observation",
      expectedDecision: "fail-closed-block",
      expectedStatus: "blocked-unverified-inventory",
      expectedAdmissible: false,
      expectedBlockCode: "ERR_STALE_INVENTORY_OBSERVATION",
      mutate: () => {},
      evalClock: new Date(now.getTime() + OWNER_GATES_MAX_AGE_MS + 1000),
    },
  ];

  return cases.map((c) => {
    const input = makeValidMockInput(now);
    c.mutate(input);
    const ev = evaluateOwned7735hsRule1PreFlight(input, c.evalClock ?? now);
    const codeOk =
      c.expectedBlockCode === null || ev.blockCodes.includes(c.expectedBlockCode);
    if (
      ev.decision !== c.expectedDecision ||
      ev.status !== c.expectedStatus ||
      ev.admissibleForPhysicalFlash !== c.expectedAdmissible ||
      !codeOk
    ) {
      throw new CometQInventoryError(
        "ERR_SELF_CHECK_FAILED",
        `Self-check '${c.checkId}' failed: expected (${c.expectedDecision}, ${c.expectedStatus}, ${c.expectedBlockCode}), got (${ev.decision}, ${ev.status}, [${ev.blockCodes.join(", ")}]).`,
      );
    }
    return {
      checkId: c.checkId,
      expectedDecision: c.expectedDecision,
      expectedStatus: c.expectedStatus,
      expectedAdmissible: c.expectedAdmissible,
      expectedBlockCode: c.expectedBlockCode,
      actualDecision: ev.decision,
      actualStatus: ev.status,
      actualAdmissible: ev.admissibleForPhysicalFlash,
      actualBlockCodes: ev.blockCodes,
      passed: true,
    };
  });
}

// ---------------------------------------------------------------------------
// Canonical Payload & Runner
// ---------------------------------------------------------------------------

export function buildCometQInventoryCanonicalPayloadForCid(
  receipt: CometQInventoryPreFlightPayload | CometQInventoryReceiptOutput,
): CometQInventoryPreFlightPayload {
  return {
    schema: receipt.schema,
    cidType: receipt.cidType,
    mode: receipt.mode,
    evidenceLevel: receipt.evidenceLevel,
    physicalScorePct: receipt.physicalScorePct,
    strictHardwareVerified: receipt.strictHardwareVerified,
    physicalAcceptanceClaimed: receipt.physicalAcceptanceClaimed,
    requiresOwnerPhysicalGate: receipt.requiresOwnerPhysicalGate,
    admissibleForPhysicalFlash: receipt.admissibleForPhysicalFlash,
    status: receipt.status,
    vmKind: receipt.vmKind,
    noAospRuntimeFallback: receipt.noAospRuntimeFallback,
    runtimeFallbackToLineageOs: receipt.runtimeFallbackToLineageOs,
    noLinuxVmPremise: receipt.noLinuxVmPremise,
    logicalSectorBytes: receipt.logicalSectorBytes,
    physicalSectorBytes: receipt.physicalSectorBytes,
    reject4Kn: receipt.reject4Kn,
    zeroNvmeWritesConfirmed: receipt.zeroNvmeWritesConfirmed,
    zeroOsFlashingConfirmed: receipt.zeroOsFlashingConfirmed,
    zeroSecretReadsConfirmed: receipt.zeroSecretReadsConfirmed,
    zeroPrivateKeyMaterialConfirmed: receipt.zeroPrivateKeyMaterialConfirmed,
    forbiddenTokensAbsent: receipt.forbiddenTokensAbsent,
    handanTocScope: receipt.handanTocScope,
    linearRefs: receipt.linearRefs,
    policyRefs: receipt.policyRefs,
    crossVerification: receipt.crossVerification,
    authoritativeLocalHardwareAnchor: receipt.authoritativeLocalHardwareAnchor,
    networkReachability: receipt.networkReachability,
    liveEvaluation: receipt.liveEvaluation,
    selfChecks: receipt.selfChecks,
    summary: receipt.summary,
    note: receipt.note,
  };
}

export async function runCometQInventoryPreFlight(
  options: RunCometQInventoryOptions = {},
): Promise<CometQInventoryReceiptOutput> {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const mode = options.mode ?? "dry-run";
  const hostname = options.hostname ?? COMETQ_DEFAULT_HOSTNAME;
  const fallbackIp = options.fallbackIp ?? COMETQ_DEFAULT_IP;

  assertStrictPreFlightPhysicalGate(
    {
      evidenceLevel: "pre-hardware-inventory-preflight",
      physicalScorePct: options.requestedPhysicalScorePct ?? 0,
      strictHardwareVerified: options.strictHardwareVerifiedOverride ?? false,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: options.requiresOwnerPhysicalGateOverride ?? true,
    },
    "cometq-inventory-options",
  );

  const logicalSectorBytes = options.logicalSectorBytesOverride ?? EXPECTED_LOGICAL_SECTOR_BYTES;
  if (logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new CometQInventoryError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Only 512e logical sector geometry (512 B) is permitted; got ${logicalSectorBytes}.`,
    );
  }

  const vmKind = options.vmKindOverride ?? "awai-vm-android";
  if (vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(vmKind)) {
    throw new CometQInventoryError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Only Android OS VM (awai-vm-android) is permitted; got '${vmKind}' (ADR-0011).`,
    );
  }

  const bundle = loadAndValidateDistributionProfile(repoRoot);
  assertNoOtehonFallback(bundle.profile.invariants);
  assertNoLinuxVmPremise({
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    noLinuxVmPremise: bundle.profile.invariants.noLinuxVmPremise,
  });
  assertLogicalSector512e(bundle.hardware.storage.logicalSectorBytes, "hardware-7735hs.json");

  const manifest = build7735hsP5Manifest({ repoRoot });
  const now =
    options.nowOverride ??
    (mode === "dry-run" ? new Date("2026-12-16T00:00:00.000Z") : new Date());
  const observedAt = now.toISOString();

  const networkReachability: CometQNetworkReachabilitySnapshot =
    mode === "live-readonly"
      ? await (options.probeOverride ?? probeLiveCometQReachability)({
          hostname,
          fallbackIp,
          ports: COMETQ_READONLY_TCP_PORTS,
          now,
        })
      : {
          probeExecuted: false,
          nonDestructiveTcpConnectOnly: true,
          hostname,
          fallbackIp,
          dnsLookup: {
            resolvedAddress: null,
            error: "dry-run-no-network-probe",
          },
          tcpProbes: [],
          anyEndpointReachable: false,
          observedAt,
        };

  // Authoritative local repo spec supplies architecture/device/512e/stop-conditions only;
  // zero guessed serialSha256 / imageSha256 / rollbackPathVerified.
  const defaultRuleInput: Owned7735hsRule1PreFlightInput = {
    operation: "os-flash",
    deviceClass: EXPECTED_7735HS_DEVICE_CLASS,
    deviceRegistryId: bundle.hardware.deviceId,
    registeredOwnedDevice: bundle.hardware.confirmedPhysicalReference,
    compatibilityVerified: false,
    imageSha256: null,
    logicalSectorBytes: bundle.hardware.storage.logicalSectorBytes,
    vmKind: bundle.profile.otehonOracle.oracleVm.vmKind,
    stopConditionsDefined: true,
    stopConditions: [
      "abort-if-4kn-sector-detected",
      "abort-if-serial-or-image-hash-mismatch",
      "abort-if-rollback-unverified",
      "abort-if-nvme-or-uefi-keys-mismatch",
    ],
    rollbackPathVerified: false,
    targetDeviceConfirmed: false,
    permanentHardwareStateChange: false,
    personalDataRecorded: false,
    secretsLogged: false,
    mutatesPort8788: false,
    touchesGftd: false,
    observedAt,
    deviceAccess: {
      channel: "comet-q",
      inventory: {
        inventoryId: null,
        inventoriedAt: null,
        serialSha256: null,
        abi: bundle.hardware.architecture,
        imageSha256: null,
      },
      observed: {
        serialSha256: null,
        abi: bundle.hardware.architecture,
        imageSha256: null,
      },
      observedAt,
      secretsLogged: false,
      mutatesPort8788: false,
      touchesGftd: false,
    },
  };

  const ruleInput: Owned7735hsRule1PreFlightInput = options.inventoryInputOverride
    ? {
        ...defaultRuleInput,
        ...options.inventoryInputOverride,
        deviceAccess: options.inventoryInputOverride.deviceAccess ?? defaultRuleInput.deviceAccess,
      }
    : defaultRuleInput;

  const evaluation = evaluateOwned7735hsRule1PreFlight(ruleInput, now);
  const selfChecks = runInventoryPreFlightSelfChecks(now);

  const payload: CometQInventoryPreFlightPayload = {
    schema: COMETQ_INVENTORY_RECEIPT_SCHEMA,
    cidType: COMETQ_INVENTORY_RECEIPT_CID_TYPE,
    mode,
    evidenceLevel: "pre-hardware-inventory-preflight",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    requiresOwnerPhysicalGate: true,
    admissibleForPhysicalFlash: evaluation.admissibleForPhysicalFlash,
    status: evaluation.status,
    vmKind: "awai-vm-android",
    noAospRuntimeFallback: true,
    runtimeFallbackToLineageOs: false,
    noLinuxVmPremise: true,
    logicalSectorBytes: 512,
    physicalSectorBytes: EXPECTED_PHYSICAL_SECTOR_BYTES as 4096,
    reject4Kn: true,
    zeroNvmeWritesConfirmed: true,
    zeroOsFlashingConfirmed: true,
    zeroSecretReadsConfirmed: true,
    zeroPrivateKeyMaterialConfirmed: true,
    forbiddenTokensAbsent: true,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1036", "KOTOBA-1045", "KOTOBA-296"],
    policyRefs: [
      "owner-gates-policy.mts#owned-device-verification",
      "owner-gates-policy.mts#device-access-channel",
    ],
    crossVerification: {
      manifestCid: manifest.manifestCid,
      profileSha256: bundle.profileSha256,
      hardwareSha256: bundle.hardwareSha256,
    },
    authoritativeLocalHardwareAnchor: {
      profilePath: bundle.profilePath,
      hardwarePath: bundle.hardwarePath,
      deviceId: bundle.hardware.deviceId,
      smbiosUuid: bundle.hardware.identity.smbiosUuid,
      expectedAbi: bundle.hardware.architecture,
      diskBytes: bundle.hardware.storage.diskBytes,
      sectorFormat: "512e",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      reject4Kn: true,
      gptPartitionCount: bundle.hardware.storage.gpt.partitionCount,
      physicalAcceptanceStatus: "unverified",
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    networkReachability,
    liveEvaluation: {
      ruleInput,
      evaluation,
    },
    selfChecks: {
      allPassed: true,
      count: selfChecks.length,
      checks: selfChecks,
    },
    summary: {
      preflightId: "7735hs-cometq-inventory",
      admissibleForPhysicalFlash: evaluation.admissibleForPhysicalFlash,
      status: evaluation.status,
      cometQReachable: networkReachability.anyEndpointReachable,
      missingOrUnverifiedFieldCount: evaluation.missingOrUnverifiedFields.length,
      missingOrUnverifiedFields: evaluation.missingOrUnverifiedFields,
      selfCheckCount: selfChecks.length,
      zeroNvmeWritesConfirmed: true,
      zeroOsFlashingConfirmed: true,
      zeroSecretReadsConfirmed: true,
      zeroPrivateKeyMaterialConfirmed: true,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      requiresOwnerPhysicalGate: true,
    },
    note:
      evaluation.status === "blocked-unverified-inventory"
        ? `Non-destructive Rule (1) & Rule (8) Comet Q (${hostname}/${fallbackIp}) 7735HS inventory pre-flight completed with zero NVMe writes and zero OS flashing: cometQReachable=${String(networkReachability.anyEndpointReachable)}, fail-closed status='blocked-unverified-inventory', admissibleForPhysicalFlash=false due to unverified inventory fields [${evaluation.missingOrUnverifiedFields.join(", ")}]. Strictly KOTOBA-296: physicalScorePct=0, strictHardwareVerified=false, requiresOwnerPhysicalGate=true.`
        : "Pre-flight inventory admissible proposal-only (zero authority minted; zero NVMe writes; physicalScorePct=0).",
  };

  assertForbiddenTokensAbsentFromInventoryReceipt(payload);

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  const output: CometQInventoryReceiptOutput = {
    receiptCid: cid,
    receiptCidType: COMETQ_INVENTORY_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...payload,
  };

  assertForbiddenTokensAbsentFromInventoryReceipt(output);
  return output;
}

// ---------------------------------------------------------------------------
// Post-Seal Verifier
// ---------------------------------------------------------------------------

export function verifyCometQInventoryReceipt(
  receipt: CometQInventoryReceiptOutput,
  options: { repoRoot?: string } = {},
): {
  verified: true;
  receiptCid: string;
  dagCborSha256: string;
  admissibleForPhysicalFlash: boolean;
  status: PreFlightInventoryStatus;
  cometQReachable: boolean;
  zeroNvmeWritesConfirmed: true;
  zeroOsFlashingConfirmed: true;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  requiresOwnerPhysicalGate: true;
} {
  if (!receipt || typeof receipt !== "object" || receipt.schema !== COMETQ_INVENTORY_RECEIPT_SCHEMA) {
    throw new CometQInventoryError(
      "ERR_RECEIPT_INVALID_SCHEMA",
      `Expected schema '${COMETQ_INVENTORY_RECEIPT_SCHEMA}', got '${String((receipt as { schema?: unknown })?.schema)}'.`,
    );
  }

  assertForbiddenTokensAbsentFromInventoryReceipt(receipt);
  assertStrictPreFlightPhysicalGate(receipt, "cometq-inventory-receipt");

  if (
    receipt.zeroNvmeWritesConfirmed !== true ||
    receipt.zeroOsFlashingConfirmed !== true ||
    receipt.zeroSecretReadsConfirmed !== true
  ) {
    throw new CometQInventoryError(
      "ERR_DESTRUCTIVE_OPERATION_FORBIDDEN",
      "Comet Q pre-flight receipt must confirm zero NVMe writes, zero OS flashing, and zero secret reads.",
    );
  }

  if (receipt.vmKind !== "awai-vm-android" || receipt.noLinuxVmPremise !== true) {
    throw new CometQInventoryError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Comet Q pre-flight receipt violates ADR-0011 Android OS VM invariant.",
    );
  }
  if (receipt.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES || receipt.reject4Kn !== true) {
    throw new CometQInventoryError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "Comet Q pre-flight receipt violates 512e logical sector invariant.",
    );
  }
  if (receipt.noAospRuntimeFallback !== true || receipt.runtimeFallbackToLineageOs === true) {
    throw new CometQInventoryError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "Comet Q pre-flight receipt violates Otehon non-fallback invariant.",
    );
  }

  if (!CIDV1_BASE32_REGEX.test(receipt.receiptCid)) {
    throw new CometQInventoryError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Invalid DAG-CBOR CIDv1 string: '${String(receipt.receiptCid)}'.`,
    );
  }

  const canonical = buildCometQInventoryCanonicalPayloadForCid(receipt);
  const recomputed = computeDagCborCidV1(canonical as unknown as DagCborValue);
  if (
    recomputed.cid !== receipt.receiptCid ||
    recomputed.sha256Hex !== receipt.dagCborSha256 ||
    recomputed.cborBytes.length !== receipt.dagCborByteLength
  ) {
    throw new CometQInventoryError(
      "ERR_RECEIPT_CID_MISMATCH",
      `Comet Q inventory DAG-CBOR CIDv1 mismatch: stored=${receipt.receiptCid}, recomputed=${recomputed.cid}.`,
    );
  }

  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(repoRoot);
  const manifest = build7735hsP5Manifest({ repoRoot });
  if (
    receipt.crossVerification?.manifestCid !== manifest.manifestCid ||
    receipt.crossVerification?.profileSha256 !== bundle.profileSha256 ||
    receipt.crossVerification?.hardwareSha256 !== bundle.hardwareSha256
  ) {
    throw new CometQInventoryError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      "Comet Q pre-flight crossVerification bindings do not match canonical repo sources.",
    );
  }

  if (!receipt.selfChecks?.allPassed || receipt.selfChecks.count < 10) {
    throw new CometQInventoryError(
      "ERR_SELF_CHECK_FAILED",
      "Comet Q pre-flight receipt missing required 10 self-checks.",
    );
  }

  // Re-evaluate Rule 1 & Rule 8 deterministically against receipt.evaluatedAt
  const evalAt = new Date(receipt.liveEvaluation.evaluation.evaluatedAt);
  const recomputedEval = evaluateOwned7735hsRule1PreFlight(receipt.liveEvaluation.ruleInput, evalAt);
  if (
    recomputedEval.decision !== receipt.liveEvaluation.evaluation.decision ||
    recomputedEval.status !== receipt.status ||
    recomputedEval.admissibleForPhysicalFlash !== receipt.admissibleForPhysicalFlash ||
    recomputedEval.digest !== receipt.liveEvaluation.evaluation.digest
  ) {
    throw new CometQInventoryError(
      "ERR_POLICY_EVALUATION_MISMATCH",
      "Comet Q pre-flight Rule 1 & Rule 8 evaluation does not match deterministic policy digest.",
    );
  }

  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    dagCborSha256: receipt.dagCborSha256,
    admissibleForPhysicalFlash: receipt.admissibleForPhysicalFlash,
    status: receipt.status,
    cometQReachable: receipt.summary.cometQReachable,
    zeroNvmeWritesConfirmed: true,
    zeroOsFlashingConfirmed: true,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
  };
}

// ---------------------------------------------------------------------------
// Owner 10-Field Inventory Template Builder & Fail-Closed File Loader
// ---------------------------------------------------------------------------

const OWNER_INVENTORY_TOP_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "operation",
  "deviceClass",
  "deviceRegistryId",
  "registeredOwnedDevice",
  "smbiosUuid",
  "compatibilityVerified",
  "imageSha256",
  "logicalSectorBytes",
  "vmKind",
  "stopConditionsDefined",
  "stopConditions",
  "rollbackPathVerified",
  "targetDeviceConfirmed",
  "permanentHardwareStateChange",
  "personalDataRecorded",
  "secretsLogged",
  "mutatesPort8788",
  "touchesGftd",
  "observedAt",
  "physicalScorePct",
  "strictHardwareVerified",
  "requiresOwnerPhysicalGate",
  "deviceAccess",
  "ownerChecklist",
]);

const OWNER_INVENTORY_DEVICE_ACCESS_KEYS: ReadonlySet<string> = new Set([
  "channel",
  "onLabLan",
  "inventory",
  "observed",
  "observedAt",
  "secretsLogged",
  "mutatesPort8788",
  "touchesGftd",
]);

const OWNER_INVENTORY_RECORD_KEYS: ReadonlySet<string> = new Set([
  "inventoryId",
  "inventoriedAt",
  "serialSha256",
  "abi",
  "imageSha256",
]);

const OWNER_INVENTORY_OBSERVED_KEYS: ReadonlySet<string> = new Set([
  "serialSha256",
  "abi",
  "imageSha256",
]);

const OWNER_INVENTORY_CHECKLIST_KEYS: ReadonlySet<string> = new Set([
  "field",
  "jsonPointer",
  "expectedFormat",
  "measurementProcedureReadOnly",
  "failClosedCode",
]);

function assertAllowedObjectKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new CometQInventoryError(
        "ERR_OWNER_INVENTORY_UNKNOWN_KEY",
        `${label}: unexpected key '${k}'.`,
      );
    }
  }
}

export function buildCometQOwnerInventoryTemplate(
  repoRoot?: string,
): CometQOwnerInventoryFile {
  const root = repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(root);
  const smbiosUuid = bundle.hardware.identity.smbiosUuid;
  return {
    schema: COMETQ_OWNER_INVENTORY_INPUT_SCHEMA,
    operation: "os-flash",
    deviceClass: EXPECTED_7735HS_DEVICE_CLASS,
    deviceRegistryId: bundle.hardware.deviceId,
    registeredOwnedDevice: true,
    smbiosUuid,
    compatibilityVerified: false,
    imageSha256: null,
    logicalSectorBytes: 512,
    vmKind: "awai-vm-android",
    stopConditionsDefined: true,
    stopConditions: [
      "abort-if-4kn-sector-detected",
      "abort-if-serial-or-image-hash-mismatch",
      "abort-if-rollback-unverified",
      "abort-if-nvme-or-uefi-keys-mismatch",
    ],
    rollbackPathVerified: false,
    targetDeviceConfirmed: false,
    permanentHardwareStateChange: false,
    personalDataRecorded: false,
    secretsLogged: false,
    mutatesPort8788: false,
    touchesGftd: false,
    observedAt: null,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    requiresOwnerPhysicalGate: true,
    deviceAccess: {
      channel: "comet-q",
      inventory: {
        inventoryId: null,
        inventoriedAt: null,
        serialSha256: null,
        abi: "x86_64",
        imageSha256: null,
      },
      observed: {
        serialSha256: null,
        abi: "x86_64",
        imageSha256: null,
      },
      observedAt: null,
      secretsLogged: false,
      mutatesPort8788: false,
      touchesGftd: false,
    },
    ownerChecklist: [
      {
        field: "compatibilityVerified",
        jsonPointer: "/compatibilityVerified",
        expectedFormat: "boolean (true only after verified)",
        measurementProcedureReadOnly: `Confirm AMD Ryzen 7 7735HS CPUID (AuthenticAMD, family 25, model 68, 8C/16T, hypervisor bit 0), SMBIOS UUID ${smbiosUuid}, 512e NVMe (logical 512 B), and UEFI Secure Boot read-only via Comet Q / Lab LAN before setting true.`,
        failClosedCode: "ERR_DEVICE_COMPATIBILITY_UNVERIFIED",
      },
      {
        field: "imageSha256",
        jsonPointer: "/imageSha256",
        expectedFormat: "lowercase 64-hex SHA-256 string",
        measurementProcedureReadOnly:
          "Compute SHA-256 of the exact signed target OS image artifact to be evaluated; must match both deviceAccess.inventory.imageSha256 and deviceAccess.observed.imageSha256.",
        failClosedCode: "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      },
      {
        field: "rollbackPathVerified",
        jsonPointer: "/rollbackPathVerified",
        expectedFormat: "boolean (true only after verified)",
        measurementProcedureReadOnly:
          "Confirm a tested physical recovery medium / A-B boot slot rollback path and UEFI recovery access exist before setting true (zero NVMe writes).",
        failClosedCode: "ERR_ROLLBACK_PATH_UNVERIFIED",
      },
      {
        field: "targetDeviceConfirmed",
        jsonPointer: "/targetDeviceConfirmed",
        expectedFormat: "boolean (true only after verified)",
        measurementProcedureReadOnly: `Confirm over Comet Q KVM video/serial (${COMETQ_DEFAULT_HOSTNAME} / ${COMETQ_DEFAULT_IP}) that the attached target is physical device ${bundle.hardware.deviceId}.`,
        failClosedCode: "ERR_TARGET_DEVICE_UNCONFIRMED",
      },
      {
        field: "inventory.inventoryId",
        jsonPointer: "/deviceAccess/inventory/inventoryId",
        expectedFormat: "string matching ^[a-z0-9][a-z0-9._-]{1,63}$",
        measurementProcedureReadOnly:
          "Copy the registered device inventory identifier from the owner asset record (never use secrets or personal identifiers).",
        failClosedCode: "ERR_INVENTORY_ID_MISSING",
      },
      {
        field: "inventory.inventoriedAt",
        jsonPointer: "/deviceAccess/inventory/inventoriedAt",
        expectedFormat: "ISO-8601 timestamp with timezone (not in the future)",
        measurementProcedureReadOnly:
          "Record the exact UTC ISO-8601 timestamp when the physical inventory record was created or confirmed.",
        failClosedCode: "ERR_INVENTORY_TIMESTAMP_INVALID",
      },
      {
        field: "inventory.serialSha256",
        jsonPointer: "/deviceAccess/inventory/serialSha256",
        expectedFormat: "lowercase 64-hex SHA-256 string (never raw serial)",
        measurementProcedureReadOnly:
          "Hash the registered hardware serial number locally with SHA-256 (UTF-8, no trailing newline) and store only the lowercase 64-hex digest.",
        failClosedCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      },
      {
        field: "observed.serialSha256",
        jsonPointer: "/deviceAccess/observed/serialSha256",
        expectedFormat:
          "lowercase 64-hex SHA-256 string (must match inventory.serialSha256)",
        measurementProcedureReadOnly:
          "Read the hardware serial read-only from the live 7735HS BIOS/SMBIOS view over Comet Q / Lab LAN, hash locally with SHA-256 (never store raw serial), and verify equality with inventory.serialSha256.",
        failClosedCode: "ERR_INVENTORY_SERIAL_UNVERIFIED",
      },
      {
        field: "inventory.imageSha256",
        jsonPointer: "/deviceAccess/inventory/imageSha256",
        expectedFormat:
          "lowercase 64-hex SHA-256 string (must match top-level imageSha256)",
        measurementProcedureReadOnly:
          "Record the lowercase 64-hex SHA-256 of the expected signed image from the inventory manifest.",
        failClosedCode: "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      },
      {
        field: "observed.imageSha256",
        jsonPointer: "/deviceAccess/observed/imageSha256",
        expectedFormat:
          "lowercase 64-hex SHA-256 string (must match inventory.imageSha256)",
        measurementProcedureReadOnly:
          "Recompute the lowercase 64-hex SHA-256 read-only on the staged target image artifact and verify equality with inventory.imageSha256 and top-level imageSha256.",
        failClosedCode: "ERR_INVENTORY_IMAGE_HASH_UNVERIFIED",
      },
    ],
  };
}

export function loadAndParseCometQOwnerInventoryFile(
  filePath: string,
  now: Date = new Date(),
  repoRoot?: string,
): Owned7735hsRule1PreFlightInput {
  const raw = readFileSync(resolve(filePath), "utf8");
  assertForbiddenTokensAbsentFromInventoryReceipt(raw);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_JSON",
      `Failed to parse owner inventory file '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      "Owner inventory file must be a JSON object.",
    );
  }
  const o = parsed as Record<string, unknown>;
  if (o.schema !== COMETQ_OWNER_INVENTORY_INPUT_SCHEMA) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      `Expected schema '${COMETQ_OWNER_INVENTORY_INPUT_SCHEMA}', got '${String(o.schema)}'.`,
    );
  }
  assertAllowedObjectKeys(o, OWNER_INVENTORY_TOP_KEYS, "owner-inventory");

  if (o.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES) {
    throw new CometQInventoryError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `Owner inventory logicalSectorBytes must be 512 (512e); got ${String(o.logicalSectorBytes)}.`,
    );
  }
  if (o.vmKind !== "awai-vm-android" || isRetiredLinuxVmValue(o.vmKind)) {
    throw new CometQInventoryError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      `Owner inventory vmKind must be 'awai-vm-android'; got '${String(o.vmKind)}'.`,
    );
  }
  assertStrictPreFlightPhysicalGate(
    {
      evidenceLevel: "pre-hardware-inventory-preflight",
      physicalScorePct: o.physicalScorePct,
      strictHardwareVerified: o.strictHardwareVerified,
      physicalAcceptanceClaimed: false,
      requiresOwnerPhysicalGate: o.requiresOwnerPhysicalGate,
    },
    "owner-inventory-file",
  );

  const root = repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const bundle = loadAndValidateDistributionProfile(root);
  if (o.operation !== "os-flash") {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      `Owner inventory operation must be 'os-flash'; got '${String(o.operation)}'.`,
    );
  }
  if (o.deviceClass !== EXPECTED_7735HS_DEVICE_CLASS) {
    throw new CometQInventoryError(
      "ERR_DEVICE_CLASS_MISMATCH",
      `Owner inventory deviceClass must be '${EXPECTED_7735HS_DEVICE_CLASS}'; got '${String(o.deviceClass)}'.`,
    );
  }
  if (o.smbiosUuid !== bundle.hardware.identity.smbiosUuid) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      `Owner inventory smbiosUuid does not match authoritative hardware anchor '${bundle.hardware.identity.smbiosUuid}'.`,
    );
  }

  const da = o.deviceAccess;
  if (!da || typeof da !== "object" || Array.isArray(da)) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      "Owner inventory deviceAccess must be an object.",
    );
  }
  const dao = da as Record<string, unknown>;
  assertAllowedObjectKeys(dao, OWNER_INVENTORY_DEVICE_ACCESS_KEYS, "owner-inventory.deviceAccess");
  if (!dao.inventory || typeof dao.inventory !== "object" || Array.isArray(dao.inventory)) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      "Owner inventory deviceAccess.inventory must be an object.",
    );
  }
  const inv = dao.inventory as Record<string, unknown>;
  assertAllowedObjectKeys(inv, OWNER_INVENTORY_RECORD_KEYS, "owner-inventory.deviceAccess.inventory");
  if (!dao.observed || typeof dao.observed !== "object" || Array.isArray(dao.observed)) {
    throw new CometQInventoryError(
      "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
      "Owner inventory deviceAccess.observed must be an object.",
    );
  }
  const obs = dao.observed as Record<string, unknown>;
  assertAllowedObjectKeys(obs, OWNER_INVENTORY_OBSERVED_KEYS, "owner-inventory.deviceAccess.observed");

  if (o.ownerChecklist !== undefined) {
    if (!Array.isArray(o.ownerChecklist) || o.ownerChecklist.length !== 10) {
      throw new CometQInventoryError(
        "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
        "Owner inventory ownerChecklist must contain exactly 10 entries.",
      );
    }
    for (const item of o.ownerChecklist) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new CometQInventoryError(
          "ERR_OWNER_INVENTORY_INVALID_SCHEMA",
          "Owner inventory ownerChecklist entry must be an object.",
        );
      }
      assertAllowedObjectKeys(
        item as Record<string, unknown>,
        OWNER_INVENTORY_CHECKLIST_KEYS,
        "owner-inventory.ownerChecklist[]",
      );
    }
  }

  // Only default the probe's own observedAt when the owner template leaves it null;
  // never default inventory.inventoriedAt or any of the 10 owner-supplied fields.
  const effectiveObservedAt =
    typeof o.observedAt === "string" ? o.observedAt : o.observedAt === null ? now.toISOString() : String(o.observedAt);
  const effectiveDeviceObservedAt =
    typeof dao.observedAt === "string"
      ? dao.observedAt
      : dao.observedAt === null || dao.observedAt === undefined
        ? effectiveObservedAt
        : String(dao.observedAt);

  return {
    operation: "os-flash",
    deviceClass: o.deviceClass as string,
    deviceRegistryId: o.deviceRegistryId as string,
    registeredOwnedDevice: o.registeredOwnedDevice as boolean,
    compatibilityVerified: o.compatibilityVerified as boolean,
    imageSha256: (o.imageSha256 ?? null) as string | null,
    logicalSectorBytes: o.logicalSectorBytes as number,
    vmKind: o.vmKind as string,
    stopConditionsDefined: o.stopConditionsDefined as boolean,
    stopConditions: o.stopConditions as string[],
    rollbackPathVerified: o.rollbackPathVerified as boolean,
    targetDeviceConfirmed: o.targetDeviceConfirmed as boolean,
    permanentHardwareStateChange: o.permanentHardwareStateChange as boolean,
    personalDataRecorded: o.personalDataRecorded as boolean,
    secretsLogged: o.secretsLogged as boolean,
    mutatesPort8788: o.mutatesPort8788 as boolean,
    touchesGftd: o.touchesGftd as boolean,
    observedAt: effectiveObservedAt,
    deviceAccess: {
      channel: dao.channel as "comet-q" | "lab-lan",
      ...(dao.onLabLan !== undefined ? { onLabLan: dao.onLabLan as boolean } : {}),
      inventory: {
        inventoryId: (inv.inventoryId ?? null) as string | null,
        inventoriedAt: (inv.inventoriedAt ?? null) as string | null,
        serialSha256: (inv.serialSha256 ?? null) as string | null,
        abi: (inv.abi ?? null) as string | null,
        imageSha256: (inv.imageSha256 ?? null) as string | null,
      },
      observed: {
        serialSha256: (obs.serialSha256 ?? null) as string | null,
        abi: (obs.abi ?? null) as string | null,
        imageSha256: (obs.imageSha256 ?? null) as string | null,
      },
      observedAt: effectiveDeviceObservedAt,
      secretsLogged: dao.secretsLogged as boolean,
      mutatesPort8788: dao.mutatesPort8788 as boolean,
      touchesGftd: dao.touchesGftd as boolean,
    },
  };
}

// ---------------------------------------------------------------------------
// Fail-Closed CLI Parser & Entrypoint
// ---------------------------------------------------------------------------

export function parseCometQInventoryCliArgs(argv: string[]): ParsedCometQCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (DESTRUCTIVE_CLI_FLAGS.some((f) => token === f || token.startsWith(`${f}=`))) {
      throw new CometQInventoryError(
        "ERR_DESTRUCTIVE_OPERATION_FORBIDDEN",
        `Refused destructive flag '${token}': Rule (1)/(8) pre-flight forbids NVMe writes, OS flashing, and KVM HID mutation.`,
      );
    }
    if (FORBIDDEN_DIRECT_HOST_TOKENS.some((tok) => token.toLowerCase().includes(tok))) {
      throw new CometQInventoryError(
        "ERR_FORBIDDEN_PHYSICAL_HOST",
        `Refused argument referencing forbidden direct host (${token}).`,
      );
    }
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new CometQInventoryError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises are forbidden (ADR-0011).",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val) || val !== "awai-vm-android") {
        throw new CometQInventoryError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted (ADR-0011).`,
        );
      }
    }
    if (token === "--4kn" || token.startsWith("--4kn=")) {
      throw new CometQInventoryError(
        "ERR_SECTOR_SIZE_NOT_512E",
        "4Kn sector geometry is refused fail-closed; only 512e is permitted.",
      );
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--strict-hardware-verified" ||
      token.startsWith("--strict-hardware-verified=")
    ) {
      throw new CometQInventoryError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 strictly forbids bypassing requiresOwnerPhysicalGate or asserting strictHardwareVerified.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      if (Number(raw) !== 0) {
        throw new CometQInventoryError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain strictly 0 (KOTOBA-296).`,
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
        hostname: { type: "string", default: COMETQ_DEFAULT_HOSTNAME },
        ip: { type: "string", default: COMETQ_DEFAULT_IP },
        write: { type: "string" },
        "write-evidence": { type: "string" },
        out: { type: "string" },
        verify: { type: "string" },
        "inventory-file": { type: "string" },
        "emit-owner-template": { type: "boolean", default: false },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CometQInventoryError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  const rawMode =
    typeof parsed.values.mode === "string"
      ? parsed.values.mode
      : parsed.values["dry-run"]
        ? "dry-run"
        : "dry-run";
  if (rawMode !== "dry-run" && rawMode !== "live-readonly") {
    throw new CometQInventoryError(
      "ERR_UNKNOWN_MODE",
      `Unsupported --mode '${rawMode}': expected 'dry-run' or 'live-readonly'.`,
    );
  }

  const outPath =
    typeof parsed.values.write === "string"
      ? parsed.values.write
      : typeof parsed.values["write-evidence"] === "string"
        ? parsed.values["write-evidence"]
        : typeof parsed.values.out === "string"
          ? parsed.values.out
          : null;

  return {
    mode: rawMode,
    hostname: String(parsed.values.hostname ?? COMETQ_DEFAULT_HOSTNAME),
    fallbackIp: String(parsed.values.ip ?? COMETQ_DEFAULT_IP),
    outPath,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
    inventoryFilePath:
      typeof parsed.values["inventory-file"] === "string"
        ? parsed.values["inventory-file"]
        : null,
    emitOwnerTemplate: Boolean(parsed.values["emit-owner-template"]),
  };
}

export async function runCometQInventoryCli(
  argv: string[],
  options: Omit<RunCometQInventoryOptions, "mode" | "hostname" | "fallbackIp"> = {},
): Promise<
  | CometQOwnerInventoryFile
  | CometQInventoryReceiptOutput
  | {
      verified: true;
      receiptCid: string;
      dagCborSha256: string;
      admissibleForPhysicalFlash: boolean;
      status: PreFlightInventoryStatus;
      cometQReachable: boolean;
      zeroNvmeWritesConfirmed: true;
      zeroOsFlashingConfirmed: true;
      physicalScorePct: 0;
      strictHardwareVerified: false;
      requiresOwnerPhysicalGate: true;
    }
> {
  const cli = parseCometQInventoryCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.emitOwnerTemplate) {
    const template = buildCometQOwnerInventoryTemplate(repoRoot);
    if (cli.outPath) {
      const absOut = resolve(cli.outPath);
      const jsonText = `${JSON.stringify(template, null, 2)}\n`;
      assertForbiddenTokensAbsentFromInventoryReceipt(jsonText);
      mkdirSync(dirname(absOut), { recursive: true });
      writeFileSync(absOut, jsonText, "utf8");
    }
    return template;
  }

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    assertForbiddenTokensAbsentFromInventoryReceipt(raw);
    const parsed = JSON.parse(raw) as CometQInventoryReceiptOutput;
    return verifyCometQInventoryReceipt(parsed, { repoRoot });
  }

  const nowForLoader =
    options.nowOverride ??
    (cli.mode === "dry-run" ? new Date("2026-12-16T00:00:00.000Z") : new Date());
  const inventoryInputOverride = cli.inventoryFilePath
    ? loadAndParseCometQOwnerInventoryFile(cli.inventoryFilePath, nowForLoader, repoRoot)
    : options.inventoryInputOverride;

  const output = await runCometQInventoryPreFlight({
    ...options,
    repoRoot,
    mode: cli.mode,
    hostname: cli.hostname,
    fallbackIp: cli.fallbackIp,
    ...(inventoryInputOverride ? { inventoryInputOverride } : {}),
  });

  if (cli.outPath) {
    const absOut = resolve(cli.outPath);
    const jsonText = `${JSON.stringify(output, null, 2)}\n`;
    assertForbiddenTokensAbsentFromInventoryReceipt(jsonText);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, jsonText, "utf8");
  }

  return output;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  runCometQInventoryCli(process.argv.slice(2))
    .then((result) => {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    })
    .catch((err) => {
      if (err instanceof CometQInventoryError) {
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
    });
}
