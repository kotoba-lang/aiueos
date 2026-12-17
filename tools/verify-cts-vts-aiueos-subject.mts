// Gate K run with AIUEOS itself as the subject (KOTOBA-1045, lever 7).
//
// Gate K K1-K9 so far measured stock Android 17 Cuttlefish as a reference. This
// tool asks the same CTS/VTS questions of AIUEOS: the KERNEL_M3_7735HS.ELF that
// kotoba-lang/kotoba builds from 17 Amu-compiled pure-Kotoba objects, booted
// live on an isolated gad KVM (qemu-system-x86_64 -enable-kvm, a throwaway
// /tmp dir removed after the run), never on 6520 and never on macOS.
//
// A Gate K check counts on AIUEOS only when the same check function runs on an
// AIUEOS artifact. AIUEOS has no Android userspace yet (no adb shell, getprop,
// service manager, zygote, ...), so nearly every check is not-run with a
// reason and is never counted. The only checks that run are the K2 ELF64
// checks (inspectElf64Binary), applied to the kernel image AIUEOS boots.
//
// The AIUEOS kernel's own policy self-checks (the M3 harness's 145 checks,
// reported as serial markers) are recorded separately as boot observations.
// They use synthetic vectors, not Android, so they never count as CTS/VTS.
//
// Reference-only for KOTOBA-296: physicalScorePct=0, strictHardwareVerified=false,
// devicePassCounted=false, requiresOwnerPhysicalGate=true.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import { assertNoSecretMaterialInReceipt } from "./verify-7735hs-secure-boot-avb.mts";
import { inspectElf64Binary } from "./verify-cts-vts-differential-oracle.mts";
import { K4_CHECK_IDS } from "./verify-cts-vts-k4-green-cross-rerun.mts";
import {
  BASELINE_GATE_K_EVIDENCE_REL,
  buildSyntheticWidenedSnapshot,
  countWidenedChecks,
  CtsVtsWidenedDomainError,
  deriveWidenedDomainStatus,
  evaluateWidenedDomains,
  type WidenedCheck,
  type WidenedCheckCounts,
  type WidenedDomainStatus,
} from "./verify-cts-vts-widened-domains.mts";

export const AIUEOS_SUBJECT_RECEIPT_SCHEMA = "aiueos.7735hs-cts-vts-aiueos-subject-receipt.v1" as const;
export const AIUEOS_SUBJECT_RECEIPT_CID_TYPE = ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-aiueos-subject-20261218.json" as const;
export const AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT = 4;

// Markers the M3 harness prints on COM1 for each passing self-check group.
export const M3_GROUP_MARKERS = [
  "AIUEOS_M3_M2_HW_OK",
  "AIUEOS_M3_M2_AOSP_OK",
  "AIUEOS_M3_BIONIC_ZYGOTE_OK",
  "AIUEOS_M3_DEX_ART_VM_OK",
  "AIUEOS_M3_APK_INSTALLER_OK",
  "AIUEOS_M3_TREBLE_HAL_OK",
  "AIUEOS_M3_SYSTEM_SERVER_OK",
  "AIUEOS_M3_SF_LINEAGE_MEIJI_OK",
  "AIUEOS_M3_O1_BOUNDARY_OK",
] as const;
export const M3_PASS_MARKER = "AIUEOS_M3_7735HS_PASS";
export const M3_PASS_EXIT_CODE = 85; // isa-debug-exit (0x2a << 1) | 1

const R_NO_USERSPACE =
  "AIUEOS has no Android userspace yet (no adb shell, getprop, service manager, init services or app processes); the check has nothing to read on AIUEOS.";
const R_NO_NET =
  "The AIUEOS kernel brings up no network interface or routing table yet; there are no routes to inspect.";
const R_NO_DISPLAY = "AIUEOS has no SurfaceFlinger, window manager or WebView provider yet.";
const R_NO_VBMETA =
  "The AIUEOS boot path does not load or verify a vbmeta image yet; its AVB code runs only on synthetic vectors.";
const R_KERNEL_NO_RELRO =
  "PT_GNU_RELRO protects relocations a dynamic loader writes; the freestanding AIUEOS kernel image is statically linked and has no dynamic loader.";
const R_KERNEL_NO_TLS =
  "PT_TLS is a Bionic libc requirement; the freestanding AIUEOS kernel image has no libc and no thread-local storage.";
const R_KERNEL_NO_GNU_STACK =
  "The AIUEOS kernel image has no PT_GNU_STACK header; its stack is mapped by the boot page tables, not by a loader that reads PT_GNU_STACK.";
const R_NO_LINKERCONFIG = "AIUEOS has no Bionic linker or /linkerconfig namespaces yet.";

export interface SubjectDomainEvidence {
  domainId: string;
  status: WidenedDomainStatus;
  counts: WidenedCheckCounts;
  checks: WidenedCheck[];
}

export interface AiueosKernelBoot {
  host: "gad";
  accel: "kvm";
  hypervisorCommand: string;
  kotobaRepoCommit: string;
  kernelPath: "lib/kotoba.aiueos/os/aiueos/m3-zygote-art-kernel-link";
  kernelBytes: number;
  kernelSha256: string;
  kotobaTextBytes: number;
  kotobaTextSharePct: number;
  pureKotobaObjects: number;
  exports: number;
  qemuExitCode: number;
  serialLog: string;
  // ELF64 header + program header table of the booted image, hex encoded, so
  // the ELF checks can be re-run offline from the receipt.
  elfHeaderAndPhdrsHex: string;
}

export interface KernelPolicyObservation {
  marker: string;
  observed: boolean;
  countedAsCtsVts: false;
}

export interface AiueosSubjectPayload {
  schema: typeof AIUEOS_SUBJECT_RECEIPT_SCHEMA;
  cidType: typeof AIUEOS_SUBJECT_RECEIPT_CID_TYPE;
  gateId: "K";
  subject: "aiueos";
  mode: "dry-run" | "live-gad-kvm";
  evidenceLevel: "kvm";
  physicalScorePct: 0;
  strictHardwareVerified: false;
  physicalAcceptanceClaimed: false;
  devicePassCounted: false;
  requiresOwnerPhysicalGate: true;
  nonDestructiveReadOnly: true;
  noDeviceFlashed: true;
  shared6520Touched: false;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  baselineGateKReceiptCid: string;
  kernelBoot: AiueosKernelBoot | null;
  domains: SubjectDomainEvidence[];
  checkCounts: WidenedCheckCounts;
  kernelPolicyObservations: KernelPolicyObservation[];
  negativeSelfChecks: { allPassed: true; count: number; checks: { checkId: string; expected: string; actual: string; passed: true }[] };
  note: string;
}

export interface AiueosSubjectReceipt extends AiueosSubjectPayload {
  receiptCid: string;
  receiptCidType: typeof AIUEOS_SUBJECT_RECEIPT_CID_TYPE;
  dagCborSha256: string;
  dagCborByteLength: number;
}

// ---------------------------------------------------------------------------
// Gate K check inventory (K1-K9)
// ---------------------------------------------------------------------------

const K1_CHECK_IDS = [
  "k1-binder-required-services",
  "k1-selinux-enforcing",
  "k1-shell-security-context",
  "k1-kotoba-grant-default-deny",
] as const;
const K2_CHECK_IDS = [
  "k2-elf64-header",
  "k2-elf64-wx-load-segments",
  "k2-elf64-non-exec-stack",
  "k2-elf64-gnu-relro",
  "k2-libc-pt-tls",
  "k2-linker-namespaces-isolated",
] as const;
const K3_CHECK_IDS = [
  "k3-zygote64-system-server",
  "k3-dalvikvm64-version",
  "k3-dex-035-parity",
  "k3-apk-v2-v3-signing",
] as const;

function widenedCheckIds(): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const d of evaluateWidenedDomains(buildSyntheticWidenedSnapshot()).domains) {
    out[d.domainId] = d.checks.map((c) => c.checkId);
  }
  return out;
}

export function gateKCheckInventory(): Record<string, string[]> {
  const w = widenedCheckIds();
  return {
    K1: [...K1_CHECK_IDS],
    K2: [...K2_CHECK_IDS],
    K3: [...K3_CHECK_IDS],
    K4: [...K4_CHECK_IDS],
    K5: w.K5,
    K6: w.K6,
    K7: w.K7,
    K8: w.K8,
    K9: w.K9,
  };
}

function notRun(checkId: string, reason: string): WidenedCheck {
  return { checkId, result: "not-run", expected: "Gate K expectation", observed: "not observable on AIUEOS", reason };
}

function reasonFor(domainId: string, checkId: string): string {
  if (domainId === "K4") {
    if (checkId.startsWith("k4-green-cross")) return R_NO_NET;
    return R_NO_DISPLAY;
  }
  if (domainId === "K2") {
    if (checkId === "k2-elf64-gnu-relro") return R_KERNEL_NO_RELRO;
    if (checkId === "k2-libc-pt-tls") return R_KERNEL_NO_TLS;
    if (checkId === "k2-linker-namespaces-isolated") return R_NO_LINKERCONFIG;
  }
  if (domainId === "K8" && /vbmeta|avb|verified-boot|dm-verity|locked/.test(checkId)) return R_NO_VBMETA;
  return R_NO_USERSPACE;
}

// The K2 ELF64 checks, run with the Gate K inspector on the booted kernel image.
export function evaluateKernelElfChecks(elf: Uint8Array): WidenedCheck[] {
  const checks: WidenedCheck[] = [];
  let insp: ReturnType<typeof inspectElf64Binary> | null = null;
  let err = "";
  try {
    insp = inspectElf64Binary(elf, "KERNEL_M3_7735HS.ELF");
  } catch (e) {
    err = `${(e as { code?: string }).code ?? "ERR"}: ${e instanceof Error ? e.message : String(e)}`;
  }
  const headerOk = insp !== null || !/ERR_ELF64_INVALID/.test(err);
  checks.push({
    checkId: "k2-elf64-header",
    result: headerOk ? "pass" : "fail",
    expected: "ELF64 LSB x86_64 ET_EXEC/ET_DYN with a valid program header table",
    observed: insp ? `class=${insp.elfClass} data=${insp.elfData} type=${insp.elfType} machine=${insp.elfMachine} phnum=${insp.phnum}` : err,
    reason: null,
  });
  checks.push({
    checkId: "k2-elf64-wx-load-segments",
    result: insp ? "pass" : "fail",
    expected: "no PT_LOAD segment both writable and executable",
    observed: insp ? `${insp.loadSegmentCount} PT_LOAD, ${insp.wxLoadViolations} W+X` : err,
    reason: null,
  });
  if (insp && insp.hasPtGnuStack) {
    checks.push({
      checkId: "k2-elf64-non-exec-stack",
      result: insp.ptGnuStackExecutable ? "fail" : "pass",
      expected: "PT_GNU_STACK without PF_X",
      observed: insp.ptGnuStackExecutable ? "PT_GNU_STACK executable" : "PT_GNU_STACK non-executable",
      reason: null,
    });
  } else {
    checks.push(notRun("k2-elf64-non-exec-stack", R_KERNEL_NO_GNU_STACK));
  }
  return checks;
}

export function evaluateAiueosSubject(elf: Uint8Array | null): SubjectDomainEvidence[] {
  const inv = gateKCheckInventory();
  const elfChecks = elf ? evaluateKernelElfChecks(elf) : [];
  return Object.entries(inv).map(([domainId, ids]) => {
    const checks = ids.map(
      (id) => elfChecks.find((c) => c.checkId === id) ?? notRun(id, reasonFor(domainId, id)),
    );
    const counts = countWidenedChecks(checks);
    return { domainId, status: deriveWidenedDomainStatus(counts), counts, checks };
  });
}

function sumCounts(domains: SubjectDomainEvidence[]): WidenedCheckCounts {
  return domains.reduce(
    (a, d) => ({ pass: a.pass + d.counts.pass, fail: a.fail + d.counts.fail, notRun: a.notRun + d.counts.notRun }),
    { pass: 0, fail: 0, notRun: 0 },
  );
}

export function observeKernelPolicy(serialLog: string): KernelPolicyObservation[] {
  return [...M3_GROUP_MARKERS, M3_PASS_MARKER].map((marker) => ({
    marker,
    observed: serialLog.split(/\r?\n/).some((l) => l.startsWith(marker)),
    countedAsCtsVts: false,
  }));
}

export function verifySubjectDomains(domains: SubjectDomainEvidence[], counts: WidenedCheckCounts): void {
  const inv = gateKCheckInventory();
  if (JSON.stringify(domains.map((d) => d.domainId)) !== JSON.stringify(Object.keys(inv))) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "AIUEOS-subject domains must be exactly K1-K9.");
  }
  for (const d of domains) {
    if (JSON.stringify(d.checks.map((c) => c.checkId)) !== JSON.stringify(inv[d.domainId])) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", `${d.domainId} must list every Gate K check exactly once.`);
    }
    const re = countWidenedChecks(d.checks);
    if (re.pass !== d.counts.pass || re.fail !== d.counts.fail || re.notRun !== d.counts.notRun) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", `${d.domainId} counts do not match its checks.`);
    }
    if (deriveWidenedDomainStatus(re) !== d.status) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", `${d.domainId} status does not follow its counts.`);
    }
    for (const c of d.checks) {
      if (c.result === "not-run" && !c.reason) {
        throw new CtsVtsWidenedDomainError("ERR_WIDENED_NOT_RUN_WITHOUT_REASON", `${c.checkId} is not-run without a reason.`);
      }
    }
  }
  const total = sumCounts(domains);
  if (total.pass !== counts.pass || total.fail !== counts.fail || total.notRun !== counts.notRun) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Total counts do not match the domains.");
  }
}

// ---------------------------------------------------------------------------
// Boot record
// ---------------------------------------------------------------------------

export function elfHeaderAndPhdrs(elf: Uint8Array): Uint8Array {
  const b = Buffer.from(elf);
  const phoff = Number(b.readBigUInt64LE(32));
  const phentsize = b.readUInt16LE(54);
  const phnum = b.readUInt16LE(56);
  if (phoff !== 64) {
    throw new CtsVtsWidenedDomainError("ERR_ELF64_INVALID", `Expected the program header table right after the ELF header (phoff=${phoff}).`);
  }
  return new Uint8Array(b.subarray(0, phoff + phentsize * phnum));
}

export interface M3LiveReport {
  ok: boolean;
  objects: unknown[];
  symbolAudit: { totalGlobals: number };
  positiveRuns: Array<{
    backend: string;
    accel: string;
    kernelBytes: number;
    kernelSha256: string;
    kotobaTextBytes: number;
    kotobaTextSharePct: number;
    qemuExitCode: number;
    serialLog: string;
    passed: boolean;
  }>;
}

export const GAD_KVM_COMMAND =
  "qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm -cpu host -m 128M -kernel KERNEL_M3_7735HS.ELF -device isa-debug-exit,iobase=0xf4,iosize=0x04 -display none -serial file:serial.log -monitor none -no-reboot";

export function buildKernelBoot(report: M3LiveReport, elf: Uint8Array, kotobaRepoCommit: string): AiueosKernelBoot {
  const run = report.positiveRuns.find((r) => r.backend === "gad" && r.accel === "kvm");
  if (!report.ok || !run || !run.passed) {
    throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Need a passing gad KVM run from verify-m3-zygote-art-kernel-elf.mts --verify-live.");
  }
  const sha = createHash("sha256").update(elf).digest("hex");
  if (sha !== run.kernelSha256 || elf.length !== run.kernelBytes) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `Kernel image ${sha} does not match the booted image ${run.kernelSha256}.`);
  }
  if (!/^[0-9a-f]{9,40}$/.test(kotobaRepoCommit)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "kotoba repo commit must be a git hash.");
  }
  return {
    host: "gad",
    accel: "kvm",
    hypervisorCommand: GAD_KVM_COMMAND,
    kotobaRepoCommit,
    kernelPath: "lib/kotoba.aiueos/os/aiueos/m3-zygote-art-kernel-link",
    kernelBytes: run.kernelBytes,
    kernelSha256: run.kernelSha256,
    kotobaTextBytes: run.kotobaTextBytes,
    kotobaTextSharePct: run.kotobaTextSharePct,
    pureKotobaObjects: report.objects.length,
    exports: report.symbolAudit.totalGlobals,
    qemuExitCode: run.qemuExitCode,
    serialLog: run.serialLog,
    elfHeaderAndPhdrsHex: Buffer.from(elfHeaderAndPhdrs(elf)).toString("hex"),
  };
}

// ---------------------------------------------------------------------------
// Negative self-checks
// ---------------------------------------------------------------------------

function syntheticElf(flags: number[]): Uint8Array {
  const b = Buffer.alloc(64 + flags.length * 56);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  b.writeUInt16LE(2, 16);
  b.writeUInt16LE(62, 18);
  b.writeBigUInt64LE(64n, 32);
  b.writeUInt16LE(56, 54);
  b.writeUInt16LE(flags.length, 56);
  flags.forEach((f, i) => {
    b.writeUInt32LE(1, 64 + i * 56);
    b.writeUInt32LE(f, 64 + i * 56 + 4);
  });
  return new Uint8Array(b);
}

export function runAiueosSubjectNegativeSelfChecks(): AiueosSubjectPayload["negativeSelfChecks"]["checks"] {
  const out: AiueosSubjectPayload["negativeSelfChecks"]["checks"] = [];
  const wx = evaluateKernelElfChecks(syntheticElf([5, 7])).find((c) => c.checkId === "k2-elf64-wx-load-segments");
  const ok = evaluateKernelElfChecks(syntheticElf([5, 4, 6])).find((c) => c.checkId === "k2-elf64-wx-load-segments");
  if (wx?.result !== "fail" || ok?.result !== "pass") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "RWX PT_LOAD must fail and RX/R/RW must pass.");
  }
  out.push({ checkId: "asneg-01-rwx-load-segment", expected: "fail", actual: wx.result, passed: true });
  const bad = evaluateKernelElfChecks(new Uint8Array(64)).find((c) => c.checkId === "k2-elf64-header");
  if (bad?.result !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "A non-ELF image must fail the header check.");
  }
  out.push({ checkId: "asneg-02-non-elf-image", expected: "fail", actual: bad.result, passed: true });
  const domains = evaluateAiueosSubject(syntheticElf([5, 4, 6]));
  const inflated = structuredClone(domains);
  inflated[0].counts = { pass: inflated[0].counts.notRun, fail: 0, notRun: 0 };
  try {
    verifySubjectDomains(inflated, sumCounts(inflated));
    throw new Error("escaped");
  } catch (e) {
    if ((e as { code?: string }).code !== "ERR_WIDENED_COUNT_INFLATION") {
      throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Not-run counted as pass must be refused.");
    }
  }
  out.push({ checkId: "asneg-03-not-run-counted-as-pass", expected: "ERR_WIDENED_COUNT_INFLATION", actual: "ERR_WIDENED_COUNT_INFLATION", passed: true });
  const obs = observeKernelPolicy("AIUEOS_M3_M2_HW_OK\nAIUEOS_M3_M2_AOSP_FAIL\n");
  if (obs.find((o) => o.marker === "AIUEOS_M3_M2_AOSP_OK")?.observed !== false || obs.some((o) => o.countedAsCtsVts)) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "A failed M3 group must not be observed as OK.");
  }
  out.push({ checkId: "asneg-04-m3-group-fail-not-observed", expected: "observed=false", actual: "observed=false", passed: true });
  return out;
}

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

function readBaselineGateKCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, BASELINE_GATE_K_EVIDENCE_REL), "utf8");
  return String((JSON.parse(raw) as { receiptCid?: unknown }).receiptCid);
}

function canonicalPayload(r: AiueosSubjectPayload): AiueosSubjectPayload {
  return {
    schema: r.schema,
    cidType: r.cidType,
    gateId: r.gateId,
    subject: r.subject,
    mode: r.mode,
    evidenceLevel: r.evidenceLevel,
    physicalScorePct: r.physicalScorePct,
    strictHardwareVerified: r.strictHardwareVerified,
    physicalAcceptanceClaimed: r.physicalAcceptanceClaimed,
    devicePassCounted: r.devicePassCounted,
    requiresOwnerPhysicalGate: r.requiresOwnerPhysicalGate,
    nonDestructiveReadOnly: r.nonDestructiveReadOnly,
    noDeviceFlashed: r.noDeviceFlashed,
    shared6520Touched: r.shared6520Touched,
    handanTocScope: r.handanTocScope,
    linearRefs: r.linearRefs,
    baselineGateKReceiptCid: r.baselineGateKReceiptCid,
    kernelBoot: r.kernelBoot,
    domains: r.domains,
    checkCounts: r.checkCounts,
    kernelPolicyObservations: r.kernelPolicyObservations,
    negativeSelfChecks: r.negativeSelfChecks,
    note: r.note,
  };
}

export function sealAiueosSubjectPayload(payload: AiueosSubjectPayload): AiueosSubjectReceipt {
  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(canonicalPayload(payload) as unknown as DagCborValue);
  const body = canonicalPayload(payload);
  return {
    receiptCid: cid,
    receiptCidType: AIUEOS_SUBJECT_RECEIPT_CID_TYPE,
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    ...body,
  };
}

export function runAiueosSubject(
  options: { repoRoot?: string; m3Report?: M3LiveReport; kernelElf?: Uint8Array; kotobaRepoCommit?: string } = {},
): AiueosSubjectReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const negative = runAiueosSubjectNegativeSelfChecks();
  const live = options.m3Report !== undefined;
  let kernelBoot: AiueosKernelBoot | null = null;
  if (live) {
    if (!options.kernelElf || !options.kotobaRepoCommit) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Live mode needs the booted kernel image and the kotoba repo commit.");
    }
    kernelBoot = buildKernelBoot(options.m3Report!, options.kernelElf, options.kotobaRepoCommit);
  }
  const domains = evaluateAiueosSubject(live ? options.kernelElf! : null);
  const checkCounts = sumCounts(domains);
  const kernelPolicyObservations = kernelBoot ? observeKernelPolicy(kernelBoot.serialLog) : [];
  const per = domains.map((d) => `${d.domainId} ${d.status} ${d.counts.pass}/${d.counts.fail}/${d.counts.notRun}`).join(", ");
  const payload: AiueosSubjectPayload = {
    schema: AIUEOS_SUBJECT_RECEIPT_SCHEMA,
    cidType: AIUEOS_SUBJECT_RECEIPT_CID_TYPE,
    gateId: "K",
    subject: "aiueos",
    mode: live ? "live-gad-kvm" : "dry-run",
    evidenceLevel: "kvm",
    physicalScorePct: 0,
    strictHardwareVerified: false,
    physicalAcceptanceClaimed: false,
    devicePassCounted: false,
    requiresOwnerPhysicalGate: true,
    nonDestructiveReadOnly: true,
    noDeviceFlashed: true,
    shared6520Touched: false,
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1052", "KOTOBA-296"],
    baselineGateKReceiptCid: readBaselineGateKCid(repoRoot),
    kernelBoot,
    domains,
    checkCounts,
    kernelPolicyObservations,
    negativeSelfChecks: { allPassed: true, count: negative.length, checks: negative },
    note: live
      ? `Gate K K1-K9 asked of AIUEOS itself: KERNEL_M3_7735HS.ELF (sha256 ${kernelBoot!.kernelSha256}, ${kernelBoot!.pureKotobaObjects} pure-Kotoba objects) booted on an isolated gad KVM, exit ${kernelBoot!.qemuExitCode}. CTS/VTS checks ${checkCounts.pass} pass / ${checkCounts.fail} fail / ${checkCounts.notRun} not-run (${per}); not-run is never counted. The M3 self-check markers are boot observations on synthetic vectors and never count as CTS/VTS. KOTOBA-296: physicalScorePct=0, strictHardwareVerified=false, devicePassCounted=false, requiresOwnerPhysicalGate=true.`
      : `Gate K AIUEOS-subject dry-run: ${negative.length} fail-closed self-checks passed without contacting gad; every check is not-run.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealAiueosSubjectPayload(payload);
}

export function verifyAiueosSubjectReceipt(
  receipt: AiueosSubjectReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): { verified: true; receiptCid: string; checkCounts: WidenedCheckCounts } {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  if (!receipt || receipt.schema !== AIUEOS_SUBJECT_RECEIPT_SCHEMA || receipt.cidType !== AIUEOS_SUBJECT_RECEIPT_CID_TYPE) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_INVALID_SCHEMA", "Not a Gate K AIUEOS-subject receipt.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  if (
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.devicePassCounted !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.shared6520Touched !== false
  ) {
    throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", "AIUEOS-subject receipt breaks the KOTOBA-296 boundary.");
  }
  const re = computeDagCborCidV1(canonicalPayload(receipt) as unknown as DagCborValue);
  if (re.cid !== receipt.receiptCid || re.sha256Hex !== receipt.dagCborSha256 || re.cborBytes.length !== receipt.dagCborByteLength) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_CID_MISMATCH", `CID mismatch: stored ${receipt.receiptCid}, recomputed ${re.cid}.`);
  }
  if (receipt.baselineGateKReceiptCid !== readBaselineGateKCid(repoRoot)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "Baseline Gate K receipt CID does not match.");
  }
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "AIUEOS-subject receipt lacks its self-checks.");
  }
  verifySubjectDomains(receipt.domains, receipt.checkCounts);
  // Every measured result must be re-derivable from the recorded ELF headers.
  const kb = receipt.kernelBoot;
  const expected = evaluateAiueosSubject(kb ? new Uint8Array(Buffer.from(kb.elfHeaderAndPhdrsHex, "hex")) : null);
  if (JSON.stringify(expected) !== JSON.stringify(receipt.domains)) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Recorded checks do not re-derive from the recorded kernel ELF headers.");
  }
  if (kb) {
    if (kb.qemuExitCode !== M3_PASS_EXIT_CODE || !kb.serialLog.includes(M3_PASS_MARKER)) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "The recorded AIUEOS boot did not pass.");
    }
    if (JSON.stringify(observeKernelPolicy(kb.serialLog)) !== JSON.stringify(receipt.kernelPolicyObservations)) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Kernel policy observations do not match the serial log.");
    }
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Committed AIUEOS-subject receipt must be a live run.");
  }
  return { verified: true, receiptCid: receipt.receiptCid, checkCounts: receipt.checkCounts };
}

export function runAiueosSubjectCli(argv: string[]): unknown {
  const { values: v } = parseArgs({
    args: argv,
    strict: true,
    allowPositionals: false,
    options: {
      "m3-report": { type: "string" },
      "kernel-elf": { type: "string" },
      "kotoba-commit": { type: "string" },
      out: { type: "string" },
      verify: { type: "string" },
    },
  });
  if (typeof v.verify === "string") {
    const r = JSON.parse(readFileSync(resolve(v.verify), "utf8")) as AiueosSubjectReceipt;
    return verifyAiueosSubjectReceipt(r, { requireLiveExecution: r.mode === "live-gad-kvm" });
  }
  const receipt =
    typeof v["m3-report"] === "string"
      ? runAiueosSubject({
          m3Report: JSON.parse(readFileSync(resolve(v["m3-report"]), "utf8")) as M3LiveReport,
          kernelElf: new Uint8Array(readFileSync(resolve(String(v["kernel-elf"])))),
          kotobaRepoCommit: String(v["kotoba-commit"]),
        })
      : runAiueosSubject();
  if (typeof v.out === "string") {
    const abs = resolve(v.out);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
  }
  return receipt;
}

const isDirectEntry = process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);
if (isDirectEntry) {
  try {
    process.stdout.write(`${JSON.stringify(runAiueosSubjectCli(process.argv.slice(2)), null, 2)}\n`);
  } catch (err) {
    const code = err instanceof CtsVtsWidenedDomainError ? err.code : "ERR_UNEXPECTED";
    process.stderr.write(`${JSON.stringify({ ok: false, errorCode: code, message: err instanceof Error ? err.message : String(err) })}\n`);
    process.exitCode = err instanceof CtsVtsWidenedDomainError ? 2 : 1;
  }
}
