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
export const AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2 = "aiueos.7735hs-cts-vts-aiueos-subject-receipt.v2" as const;
export const AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3 = "aiueos.7735hs-cts-vts-aiueos-subject-receipt.v3" as const;
export const AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4 = "aiueos.7735hs-cts-vts-aiueos-subject-receipt.v4" as const;
export const AIUEOS_SUBJECT_RECEIPT_CID_TYPE = ":cid/p5-7735hs-cts-vts-oracle-receipt" as const;
export const DEFAULT_AIUEOS_SUBJECT_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json" as const;
export const DEFAULT_AIUEOS_SUBJECT_V3_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-aiueos-subject-20270103.json" as const;
export const DEFAULT_AIUEOS_SUBJECT_V4_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-aiueos-subject-v4-20270103.json" as const;
export const LEGACY_AIUEOS_SUBJECT_EVIDENCE_REL =
  "docs/evidence/7735hs-cts-vts-aiueos-subject-20261218.json" as const;
export const AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT = 8;
export const AIUEOS_SUBJECT_V3_NEGATIVE_SELF_CHECK_COUNT = 10;
export const AIUEOS_SUBJECT_V4_NEGATIVE_SELF_CHECK_COUNT = 12;
export const AIUEOS_SUBJECT_V1_NEGATIVE_SELF_CHECK_COUNT = 4;

export const M3_V2_MAX_BSS_END = 0x200000n;
export const M3_V3_MAX_BSS_END = 0x400000n;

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
export const M3_V2_GROUP_MARKERS = [
  ...M3_GROUP_MARKERS,
  "AIUEOS_M3_KERNEL_CODEGEN_OK",
  "AIUEOS_M3_E1000E_DRIVER_OK",
  "AIUEOS_M3_PMM_VMM_CF_OK",
] as const;
export const M3_V3_GROUP_MARKERS = [
  ...M3_GROUP_MARKERS,
  "AIUEOS_M3_PMM_VMM_CF_OK",
  "AIUEOS_M3_PMM_VMM_LIVE_OK",
  "AIUEOS_M3_SMP_SYSCALL_OK",
  "AIUEOS_M3_BINDER_ASHMEM_OK",
  "AIUEOS_M3_SELINUX_KEYMINT_OK",
  "AIUEOS_M3_VFS_PROC_SYS_DEV_OK",
  "AIUEOS_M3_INIT_NETSTACK_OK",
  "AIUEOS_M3_BIONIC_LINKER_OK",
  "AIUEOS_M3_ZYGOTE_ART_APK_OK",
  "AIUEOS_M3_TREBLE_HAL_LIVE_OK",
  "AIUEOS_M3_SYSTEM_SERVER_LIVE_OK",
  "AIUEOS_M3_WEBVIEW_LIVE_OK",
  "AIUEOS_M3_AWAI_APPS_LIVE_OK",
  "AIUEOS_M3_EXT_NATIVE_LIBS_LIVE_OK",
  "AIUEOS_M3_E1000E_DRIVER_OK",
  "AIUEOS_M3_KERNEL_CODEGEN_OK",
  "AIUEOS_M3_AVB2_AB_OK",
] as const;
export const M3_PASS_MARKER = "AIUEOS_M3_7735HS_PASS";
export const M3_PASS_EXIT_CODE = 85; // isa-debug-exit (0x2a << 1) | 1

export const UEFI_AVB2_PR_REFS = [1542, 1544, 1548, 1549, 1550, 1557, 1559] as const;
export const DUAL_ISA_KERNEL_SLICE_NAMES = [
  "o1_pmm_vmm_paging",
  "o1_selinux_keymint_crypto",
  "o1_smp_sched_kernel",
  "o1_treble_hal_kernel",
  "o1_system_server_kernel",
  "o1_vfs_proc_sys_dev_kernel",
  "o1_bionic_linker_kernel",
  "o1_zygote_art_apk_kernel",
  "o1_init_netstack_kernel",
  "o1_binder_ashmem_kernel",
] as const;
export const DUAL_ISA_KERNEL_SLICE_NAMES_V4 = [
  ...DUAL_ISA_KERNEL_SLICE_NAMES,
  "o1_awai_apps_kernel",
  "o1_avb2_ab_kernel",
  "o1_webview_kernel",
  "o1_ext_native_libs_kernel",
  "o1_asm_free_entry_kernel",
] as const;
export const DUAL_ISA_V4_KOTOBA_MAIN_COMMIT = "1fedf39b2c07f593c0ff57f5cc751fe9942047d8" as const;
export const DUAL_ISA_V4_PINNED_AMU_REVISION = "e3e1efb131933319f7e39ceef1ccffb9cd984004" as const;
export const DUAL_ISA_V4_EXPECTED_LIVE_CHECKS = 1153;
export const DUAL_ISA_V4_EXPECTED_MUTANTS = 312;
export const DUAL_ISA_V4_EXPECTED_UNIT_TESTS = 45;

const REQUIRED_O1_MODULES = [
  "o1_pmm_vmm_pt_wx",
  "o1_smp_irq_sched",
  "o1_gki_binder_grant_dispatch",
  "o1_pmm_vmm_cfree",
] as const;
const REQUIRED_O1_EXPORTS = [
  "o1-pte-verify-wx",
  "o1-grant-default-deny",
  "o1-k296-ceiling-gate",
  "o1-oac-stage-verdict",
  "o1_vma_admit_map",
  "o1_vma_admit_mprotect",
] as const;
const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_INTERP = 3;
const PT_NOTE = 4;
const PF_X = 1;
const PF_W = 2;
const PF_R = 4;
const XEN_ELFNOTE_PHYS32_ENTRY = 18;
const R_KERNEL_LAYER_NO_IMAGE =
  "Dry-run did not build or boot KERNEL_M3_7735HS.ELF; kernel-layer checks require a live ELF and gad KVM boot.";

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

export interface AiueosKernelTcbAudit {
  harnessCLines: number;
  entryAsmCodeLines: number;
  maxEntryAsmCodeLines: number;
  duplicateGlobals: number;
  missingExports: number;
  harnessObjectCount: number;
  driverObjectNames: string[];
  o1ModuleExports: Record<string, string[]>;
  noNicControlTrapped: boolean;
  amuCompilerSha256: string;
}

export interface KernelLayerCheck extends WidenedCheck {
  countedAsCtsVts: false;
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
  // Exact PT_NOTE segment bytes and TCB audit metadata (required on v2 receipts).
  pvhNoteBytesHex?: string;
  tcbAudit?: AiueosKernelTcbAudit;
}

export interface KernelPolicyObservation {
  marker: string;
  observed: boolean;
  countedAsCtsVts: false;
}

export interface UefiAvb2BootEvidence {
  host: "gad";
  accel: "kvm";
  kotobaRepoCommit: string;
  amuRevision: string;
  efiBytes: number;
  efiSha256: string;
  testsPassed: number;
  testsFailed: number;
  testsSkipped: number;
  prRefs: number[];
  countedAsCtsVts: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  hardwareGateScore: 0;
  requiresOwnerPhysicalGate: true;
}

export interface DualIsaKernelSliceEvidence {
  moduleName: string;
  prNumber: number;
  mergeCommitSha: string;
  sourceSha256: string;
  sourceLines: number;
  harnessLines: number;
  exportCount: number;
  mutantCount: number;
  liveChecks?: number;
  amuPin?: string;
  auditErrors: number;
  unitTestsPassed: number;
  unitTestsFailed: number;
  countedAsCtsVts: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  hardwareGateScore: 0;
  requiresOwnerPhysicalGate: true;
}

export interface DualIsaKernelSummary {
  kotobaMainCommit: string;
  pinnedAmuRevision: string;
  sliceCount: number;
  totalLiveChecks: number;
  totalMutantsKilled: number;
  totalMutantsSurvived: 0;
  totalAuditErrors: 0;
  totalUnitTestsPassed: number;
  totalUnitTestsFailed: 0;
  countedAsCtsVts: false;
  physicalScorePct: 0;
  strictHardwareVerified: false;
  hardwareGateScore: 0;
  requiresOwnerPhysicalGate: true;
}

export interface AiueosSubjectPayload {
  schema:
    | typeof AIUEOS_SUBJECT_RECEIPT_SCHEMA
    | typeof AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2
    | typeof AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3
    | typeof AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4;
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
  hardwareGateScore?: 0;
  hardwareDrivers?: 15;
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  baselineGateKReceiptCid: string;
  v3BaselineReceiptCid?: string;
  kernelBoot: AiueosKernelBoot | null;
  domains: SubjectDomainEvidence[];
  checkCounts: WidenedCheckCounts;
  kernelLayerChecks?: KernelLayerCheck[];
  kernelLayerCheckCounts?: WidenedCheckCounts;
  uefiAvb2Boot?: UefiAvb2BootEvidence;
  dualIsaKernelSlices?: DualIsaKernelSliceEvidence[];
  dualIsaKernelSummary?: DualIsaKernelSummary;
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

export function observeKernelPolicy(
  serialLog: string,
  groupMarkers: readonly string[] = M3_GROUP_MARKERS,
): KernelPolicyObservation[] {
  return [...groupMarkers, M3_PASS_MARKER].map((marker) => ({
    marker,
    observed: serialLog.split(/\r?\n/).some((l) => l.startsWith(marker)),
    countedAsCtsVts: false,
  }));
}

interface ParsedPhdr {
  pType: number;
  pFlags: number;
  pOffset: bigint;
  pVaddr: bigint;
  pPaddr: bigint;
  pFilesz: bigint;
  pMemsz: bigint;
  pAlign: bigint;
}

function parseElfHeaderAndPhdrs(elfHex: string): {
  validHeader: boolean;
  elfClass: number;
  elfData: number;
  elfType: number;
  elfMachine: number;
  entry: bigint;
  phdrs: ParsedPhdr[];
  error: string;
} {
  const b = Buffer.from(elfHex, "hex");
  if (b.length < 64 || b[0] !== 0x7f || b[1] !== 0x45 || b[2] !== 0x4c || b[3] !== 0x46) {
    return { validHeader: false, elfClass: 0, elfData: 0, elfType: 0, elfMachine: 0, entry: 0n, phdrs: [], error: "not an ELF image" };
  }
  const elfClass = b[4];
  const elfData = b[5];
  const elfType = b.readUInt16LE(16);
  const elfMachine = b.readUInt16LE(18);
  const entry = b.readBigUInt64LE(24);
  const phoff = Number(b.readBigUInt64LE(32));
  const phentsize = b.readUInt16LE(54);
  const phnum = b.readUInt16LE(56);
  if (elfClass !== 2 || elfData !== 1 || phentsize < 56 || phoff + phentsize * phnum > b.length) {
    return {
      validHeader: false,
      elfClass,
      elfData,
      elfType,
      elfMachine,
      entry,
      phdrs: [],
      error: `invalid ELF64 header/phdrs (class=${elfClass} data=${elfData} phentsize=${phentsize} phnum=${phnum})`,
    };
  }
  const phdrs: ParsedPhdr[] = [];
  for (let i = 0; i < phnum; i += 1) {
    const o = phoff + i * phentsize;
    phdrs.push({
      pType: b.readUInt32LE(o),
      pFlags: b.readUInt32LE(o + 4),
      pOffset: b.readBigUInt64LE(o + 8),
      pVaddr: b.readBigUInt64LE(o + 16),
      pPaddr: b.readBigUInt64LE(o + 24),
      pFilesz: b.readBigUInt64LE(o + 32),
      pMemsz: b.readBigUInt64LE(o + 40),
      pAlign: b.readBigUInt64LE(o + 48),
    });
  }
  return { validHeader: true, elfClass, elfData, elfType, elfMachine, entry, phdrs, error: "" };
}

function kernelCheck(
  checkId: string,
  ok: boolean,
  expected: string,
  observed: string,
): KernelLayerCheck {
  return { checkId, result: ok ? "pass" : "fail", expected, observed, reason: null, countedAsCtsVts: false };
}

function kernelNotRun(checkId: string, expected: string): KernelLayerCheck {
  return {
    checkId,
    result: "not-run",
    expected,
    observed: "not observable without booted kernel ELF",
    reason: R_KERNEL_LAYER_NO_IMAGE,
    countedAsCtsVts: false,
  };
}

// Kernel-layer invariants audited on the freestanding AIUEOS kernel ELF, PVH
// note, TCB purity record, O1 boundary exports and live boot log. These are
// strictly separate from Android-userspace CTS/VTS checks (countedAsCtsVts=false).
export function evaluateKernelLayerChecks(
  kb: AiueosKernelBoot | null,
  options: { maxLoadEnd?: bigint; groupMarkers?: readonly string[] } = {},
): KernelLayerCheck[] {
  const maxLoadEnd = options.maxLoadEnd ?? M3_V2_MAX_BSS_END;
  const groupMarkers = options.groupMarkers ?? M3_V2_GROUP_MARKERS;
  const maxHex = `0x${maxLoadEnd.toString(16)}`;
  const isV3 = groupMarkers.length === M3_V3_GROUP_MARKERS.length;
  const markerLabel = isV3 ? `all ${groupMarkers.length} M3 v3 markers` : `all ${groupMarkers.length} M3 v2 markers`;
  const specs: Array<[string, string]> = [
    ["kl-01-elf64-x86-64-et-exec", "ELF64 LE ET_EXEC(2) EM_X86_64(62) entry in [0x100000, 0x200000)"],
    ["kl-02-pt-load-4k-aligned-and-disjoint", "all PT_LOAD 4 KiB aligned, align>=4096, memsz>=filesz, disjoint, no W+X"],
    ["kl-03-pt-load-wx-partition-rx-ro-rw", `distinct R|X(5), R(4), R|W(6) PT_LOAD segments inside [0x100000, ${maxHex}]`],
    ["kl-04-pvh-xen-phys32-entry-note", "PT_NOTE holds Xen PVH note (namesz=4, descsz=4, type=18, 'Xen\\0', desc===e_entry)"],
    ["kl-05-no-dynamic-or-interp-freestanding", "zero PT_DYNAMIC(2) and zero PT_INTERP(3) program headers"],
    ["kl-06-c-free-tcb-purity-and-kotoba-share", "C lines=0, entryAsm<=max, dupes=0, missing=0, objects>=17, exports>=133, Kotoba share>=95%"],
    ["kl-07-o1-boundary-modules-and-exports", "O1 boundary + o1_pmm_vmm_cfree modules present with required W^X/grant exports"],
    ["kl-08-hw-wx-and-grant-policy-boot-invariants", `exit=85, hw_wx=4k_wp_nxe + ${markerLabel} + PASS, zero FAIL/MISMATCH/EXCEPTION, no-NIC trapped`],
  ];
  if (!kb) return specs.map(([id, exp]) => kernelNotRun(id, exp));

  const parsed = parseElfHeaderAndPhdrs(kb.elfHeaderAndPhdrsHex);
  const loads = parsed.phdrs.filter((p) => p.pType === PT_LOAD);
  const entryOk =
    parsed.validHeader &&
    parsed.elfType === 2 &&
    parsed.elfMachine === 62 &&
    parsed.entry >= 0x100000n &&
    parsed.entry < 0x200000n;

  const kl01 = kernelCheck(
    specs[0][0],
    entryOk,
    specs[0][1],
    parsed.validHeader
      ? `type=${parsed.elfType} machine=${parsed.elfMachine} entry=0x${parsed.entry.toString(16)}`
      : parsed.error,
  );

  const loadIssues: string[] = [];
  if (loads.length === 0) loadIssues.push("no PT_LOAD segments");
  for (const [i, p] of loads.entries()) {
    if ((p.pVaddr & 0xfffn) !== 0n || (p.pPaddr & 0xfffn) !== 0n) loadIssues.push(`PT_LOAD[${i}] unaligned addr`);
    if (p.pAlign < 4096n) loadIssues.push(`PT_LOAD[${i}] align=${p.pAlign}`);
    if (p.pMemsz < p.pFilesz) loadIssues.push(`PT_LOAD[${i}] memsz<filesz`);
    if ((p.pFlags & (PF_W | PF_X)) === (PF_W | PF_X)) loadIssues.push(`PT_LOAD[${i}] W+X`);
  }
  const sorted = [...loads].sort((a, b) => (a.pVaddr < b.pVaddr ? -1 : a.pVaddr > b.pVaddr ? 1 : 0));
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i - 1].pVaddr + sorted[i - 1].pMemsz > sorted[i].pVaddr) {
      loadIssues.push(`PT_LOAD overlap at 0x${sorted[i].pVaddr.toString(16)}`);
    }
  }
  const kl02 = kernelCheck(
    specs[1][0],
    parsed.validHeader && loadIssues.length === 0,
    specs[1][1],
    loadIssues.length === 0 ? `${loads.length} PT_LOAD 4 KiB aligned, disjoint, W^X clean` : loadIssues.join("; "),
  );

  const hasRx = loads.some((p) => p.pFlags === (PF_R | PF_X));
  const hasRo = loads.some((p) => p.pFlags === PF_R);
  const hasRw = loads.some((p) => p.pFlags === (PF_R | PF_W));
  const inBounds = loads.length > 0 && loads.every((p) => p.pVaddr >= 0x100000n && p.pVaddr + p.pMemsz <= maxLoadEnd);
  const kl03 = kernelCheck(
    specs[2][0],
    parsed.validHeader && hasRx && hasRo && hasRw && inBounds,
    specs[2][1],
    `rx=${hasRx} ro=${hasRo} rw=${hasRw} in[0x100000,${maxHex}]=${inBounds}`,
  );

  const hasPtNote = parsed.phdrs.some((p) => p.pType === PT_NOTE);
  const noteBuf = kb.pvhNoteBytesHex ? Buffer.from(kb.pvhNoteBytesHex, "hex") : Buffer.alloc(0);
  let noteOk = false;
  let noteObs = "missing PT_NOTE or pvhNoteBytesHex";
  if (hasPtNote && noteBuf.length >= 20) {
    const namesz = noteBuf.readUInt32LE(0);
    const descsz = noteBuf.readUInt32LE(4);
    const ntype = noteBuf.readUInt32LE(8);
    const name = noteBuf.subarray(12, 16).toString("latin1");
    const desc = noteBuf.readUInt32LE(16);
    noteOk =
      parsed.validHeader &&
      namesz === 4 &&
      descsz === 4 &&
      ntype === XEN_ELFNOTE_PHYS32_ENTRY &&
      name === "Xen\0" &&
      BigInt(desc) === parsed.entry;
    noteObs = `namesz=${namesz} descsz=${descsz} type=${ntype} name=${JSON.stringify(name)} desc=0x${desc.toString(16)} entry=0x${parsed.entry.toString(16)}`;
  }
  const kl04 = kernelCheck(specs[3][0], noteOk, specs[3][1], noteObs);

  const dynCount = parsed.phdrs.filter((p) => p.pType === PT_DYNAMIC).length;
  const interpCount = parsed.phdrs.filter((p) => p.pType === PT_INTERP).length;
  const kl05 = kernelCheck(
    specs[4][0],
    parsed.validHeader && dynCount === 0 && interpCount === 0,
    specs[4][1],
    `PT_DYNAMIC=${dynCount} PT_INTERP=${interpCount}`,
  );

  const tcb = kb.tcbAudit;
  const tcbOk = Boolean(
    tcb &&
      tcb.harnessCLines === 0 &&
      tcb.entryAsmCodeLines > 0 &&
      tcb.entryAsmCodeLines <= tcb.maxEntryAsmCodeLines &&
      tcb.duplicateGlobals === 0 &&
      tcb.missingExports === 0 &&
      kb.pureKotobaObjects >= 17 &&
      kb.exports >= 133 &&
      kb.kotobaTextSharePct >= 95.0,
  );
  const kl06 = kernelCheck(
    specs[5][0],
    tcbOk,
    specs[5][1],
    tcb
      ? `cLines=${tcb.harnessCLines} entryAsm=${tcb.entryAsmCodeLines}/${tcb.maxEntryAsmCodeLines} dupes=${tcb.duplicateGlobals} missing=${tcb.missingExports} objects=${kb.pureKotobaObjects} exports=${kb.exports} share=${kb.kotobaTextSharePct}%`
      : "tcbAudit absent",
  );

  const o1Map = tcb?.o1ModuleExports ?? {};
  const missingMods = REQUIRED_O1_MODULES.filter((m) => !Array.isArray(o1Map[m]) || o1Map[m].length === 0);
  const allO1Exports = new Set(Object.values(o1Map).flat());
  const missingExps = REQUIRED_O1_EXPORTS.filter((e) => !allO1Exports.has(e));
  const kl07 = kernelCheck(
    specs[6][0],
    missingMods.length === 0 && missingExps.length === 0,
    specs[6][1],
    missingMods.length === 0 && missingExps.length === 0
      ? `modules=${REQUIRED_O1_MODULES.length}/${REQUIRED_O1_MODULES.length} requiredExports=${REQUIRED_O1_EXPORTS.length}/${REQUIRED_O1_EXPORTS.length}`
      : `missingMods=[${missingMods.join(",")}] missingExports=[${missingExps.join(",")}]`,
  );

  const lines = kb.serialLog.split(/\r?\n/);
  const hasHwWx = kb.serialLog.includes("hw_wx=4k_wp_nxe");
  const missingMarkers = [...groupMarkers, M3_PASS_MARKER].filter(
    (m) => !lines.some((l) => l.startsWith(m)),
  );
  const badTokens = ["FAIL", "MISMATCH", "EXCEPTION"].filter((tok) => kb.serialLog.includes(tok));
  const noNicTrapped = tcb?.noNicControlTrapped === true;
  const kl08 = kernelCheck(
    specs[7][0],
    kb.qemuExitCode === M3_PASS_EXIT_CODE &&
      hasHwWx &&
      missingMarkers.length === 0 &&
      badTokens.length === 0 &&
      noNicTrapped,
    specs[7][1],
    `exit=${kb.qemuExitCode} hwWx=${hasHwWx} missingMarkers=[${missingMarkers.join(",")}] badTokens=[${badTokens.join(",")}] noNicTrapped=${noNicTrapped}`,
  );

  return [kl01, kl02, kl03, kl04, kl05, kl06, kl07, kl08];
}

export function verifyUefiAvb2BootEvidence(u: UefiAvb2BootEvidence | undefined): void {
  if (!u) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "v3 receipt requires uefiAvb2Boot evidence.");
  }
  if (
    u.countedAsCtsVts !== false ||
    u.physicalScorePct !== 0 ||
    u.strictHardwareVerified !== false ||
    u.hardwareGateScore !== 0 ||
    u.requiresOwnerPhysicalGate !== true
  ) {
    throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", "uefiAvb2Boot cannot inflate CTS/VTS or physical scores.");
  }
  if (
    u.host !== "gad" ||
    u.accel !== "kvm" ||
    !/^[0-9a-f]{40}$/.test(u.kotobaRepoCommit) ||
    !/^[0-9a-f]{40}$/.test(u.amuRevision) ||
    !/^[0-9a-f]{64}$/.test(u.efiSha256) ||
    u.efiBytes <= 0 ||
    u.testsPassed <= 0 ||
    u.testsFailed !== 0
  ) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "uefiAvb2Boot metadata is invalid or contains failures.");
  }
  const missingPrs = UEFI_AVB2_PR_REFS.filter((pr) => !u.prRefs.includes(pr));
  if (missingPrs.length > 0) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `uefiAvb2Boot missing PR refs: ${missingPrs.join(",")}.`);
  }
}

export function verifyDualIsaKernelSlices(slices: DualIsaKernelSliceEvidence[] | undefined): void {
  if (!Array.isArray(slices) || slices.length !== DUAL_ISA_KERNEL_SLICE_NAMES.length) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      `v3 receipt requires exactly ${DUAL_ISA_KERNEL_SLICE_NAMES.length} Dual-ISA kernel slices.`,
    );
  }
  const names = slices.map((s) => s.moduleName);
  const missing = DUAL_ISA_KERNEL_SLICE_NAMES.filter((n) => !names.includes(n));
  if (missing.length > 0 || new Set(names).size !== DUAL_ISA_KERNEL_SLICE_NAMES.length) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `dualIsaKernelSlices mismatch; missing=[${missing.join(",")}].`);
  }
  for (const s of slices) {
    if (
      s.countedAsCtsVts !== false ||
      s.physicalScorePct !== 0 ||
      s.strictHardwareVerified !== false ||
      s.hardwareGateScore !== 0 ||
      s.requiresOwnerPhysicalGate !== true
    ) {
      throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", `Slice ${s.moduleName} cannot inflate CTS/VTS or physical scores.`);
    }
    if (
      !/^[0-9a-f]{40}$/.test(s.mergeCommitSha) ||
      !/^[0-9a-f]{64}$/.test(s.sourceSha256) ||
      s.prNumber <= 0 ||
      s.sourceLines <= 0 ||
      s.harnessLines <= 0 ||
      s.exportCount !== 8 ||
      s.mutantCount <= 0 ||
      s.auditErrors !== 0 ||
      s.unitTestsPassed <= 0 ||
      s.unitTestsFailed !== 0
    ) {
      throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `Slice ${s.moduleName} audit or commit metadata is invalid.`);
    }
  }
}

export function verifyDualIsaKernelSlicesV4(
  slices: DualIsaKernelSliceEvidence[] | undefined,
  summary: DualIsaKernelSummary | undefined,
): void {
  if (!Array.isArray(slices) || slices.length !== DUAL_ISA_KERNEL_SLICE_NAMES_V4.length) {
    throw new CtsVtsWidenedDomainError(
      "ERR_RECEIPT_BINDING_MISMATCH",
      `v4 receipt requires exactly ${DUAL_ISA_KERNEL_SLICE_NAMES_V4.length} Dual-ISA kernel slices.`,
    );
  }
  const names = slices.map((s) => s.moduleName);
  const missing = DUAL_ISA_KERNEL_SLICE_NAMES_V4.filter((n) => !names.includes(n));
  if (missing.length > 0 || new Set(names).size !== DUAL_ISA_KERNEL_SLICE_NAMES_V4.length) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `dualIsaKernelSlices v4 mismatch; missing=[${missing.join(",")}].`);
  }
  let totalLiveChecks = 0;
  let totalMutants = 0;
  let totalAuditErrors = 0;
  let totalTestsPassed = 0;
  let totalTestsFailed = 0;
  for (const s of slices) {
    if (
      s.countedAsCtsVts !== false ||
      s.physicalScorePct !== 0 ||
      s.strictHardwareVerified !== false ||
      s.hardwareGateScore !== 0 ||
      s.requiresOwnerPhysicalGate !== true
    ) {
      throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", `Slice ${s.moduleName} cannot inflate CTS/VTS or physical scores.`);
    }
    if (
      !/^[0-9a-f]{40}$/.test(s.mergeCommitSha) ||
      !/^[0-9a-f]{64}$/.test(s.sourceSha256) ||
      (s.amuPin !== undefined && !/^[0-9a-f]{40}$/.test(s.amuPin)) ||
      s.prNumber <= 0 ||
      s.sourceLines <= 0 ||
      s.harnessLines <= 0 ||
      s.exportCount !== 8 ||
      s.mutantCount <= 0 ||
      typeof s.liveChecks !== "number" ||
      s.liveChecks <= 0 ||
      s.auditErrors !== 0 ||
      s.unitTestsPassed <= 0 ||
      s.unitTestsFailed !== 0
    ) {
      throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", `Slice ${s.moduleName} v4 audit or commit metadata is invalid.`);
    }
    totalLiveChecks += s.liveChecks;
    totalMutants += s.mutantCount;
    totalAuditErrors += s.auditErrors;
    totalTestsPassed += s.unitTestsPassed;
    totalTestsFailed += s.unitTestsFailed;
  }
  if (!summary) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "v4 receipt requires dualIsaKernelSummary.");
  }
  if (
    summary.countedAsCtsVts !== false ||
    summary.physicalScorePct !== 0 ||
    summary.strictHardwareVerified !== false ||
    summary.hardwareGateScore !== 0 ||
    summary.requiresOwnerPhysicalGate !== true
  ) {
    throw new CtsVtsWidenedDomainError("ERR_PHYSICAL_GATE_VIOLATION", "dualIsaKernelSummary cannot inflate CTS/VTS or physical scores.");
  }
  if (
    !/^[0-9a-f]{40}$/.test(summary.kotobaMainCommit) ||
    !/^[0-9a-f]{40}$/.test(summary.pinnedAmuRevision) ||
    summary.sliceCount !== DUAL_ISA_KERNEL_SLICE_NAMES_V4.length ||
    summary.totalLiveChecks !== totalLiveChecks ||
    summary.totalMutantsKilled !== totalMutants ||
    summary.totalMutantsSurvived !== 0 ||
    summary.totalAuditErrors !== totalAuditErrors ||
    summary.totalAuditErrors !== 0 ||
    summary.totalUnitTestsPassed !== totalTestsPassed ||
    summary.totalUnitTestsFailed !== totalTestsFailed ||
    summary.totalUnitTestsFailed !== 0
  ) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "dualIsaKernelSummary totals do not match dualIsaKernelSlices.");
  }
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

export function pvhNoteBytes(elf: Uint8Array): Uint8Array {
  const b = Buffer.from(elf);
  const phoff = Number(b.readBigUInt64LE(32));
  const phentsize = b.readUInt16LE(54);
  const phnum = b.readUInt16LE(56);
  for (let i = 0; i < phnum; i += 1) {
    const o = phoff + i * phentsize;
    if (b.readUInt32LE(o) === PT_NOTE) {
      const off = Number(b.readBigUInt64LE(o + 8));
      const filesz = Number(b.readBigUInt64LE(o + 32));
      if (off + filesz > b.length) {
        throw new CtsVtsWidenedDomainError("ERR_ELF64_INVALID", "PT_NOTE extends beyond the kernel ELF.");
      }
      return new Uint8Array(b.subarray(off, off + filesz));
    }
  }
  throw new CtsVtsWidenedDomainError("ERR_ELF64_INVALID", "Kernel ELF has no PT_NOTE program header.");
}

export interface M3DryRunReport {
  ok: boolean;
  harnessCLines: number;
  entryAsmCodeLines: number;
  maxEntryAsmCodeLines: number;
  nonKotobaSourcesFound?: string[];
}

export interface M3LiveReport {
  ok: boolean;
  amuCompiler?: { path: string; bytes: number; sha256: string };
  objects: Array<{ name?: string; globalExports?: string[] }>;
  harnessObjects?: Array<{ name?: string; globalExports?: string[] }>;
  symbolAudit: { totalGlobals: number; duplicateGlobals?: unknown[]; missingExports?: unknown[] };
  noNicControl?: { trapped: boolean } | null;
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
export const GAD_KVM_COMMAND_V2 =
  "qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm -cpu host -m 128M -kernel KERNEL_M3_7735HS.ELF -device isa-debug-exit,iobase=0xf4,iosize=0x04 -device e1000e,netdev=n0,mac=52:54:00:4b:4f:54 -netdev user,id=n0,restrict=on -display none -serial file:serial.log -monitor none -no-reboot";

function buildTcbAudit(report: M3LiveReport, dryRun?: M3DryRunReport): AiueosKernelTcbAudit {
  const allObjs = [...report.objects, ...(report.harnessObjects ?? [])];
  const o1ModuleExports: Record<string, string[]> = {};
  for (const modName of REQUIRED_O1_MODULES) {
    const found = allObjs.find((o) => o.name === modName);
    if (found && Array.isArray(found.globalExports)) {
      o1ModuleExports[modName] = [...found.globalExports];
    }
  }
  const driverObjectNames = (report.harnessObjects ?? [])
    .map((o) => o.name ?? "")
    .filter((n) => n.startsWith("o1_"));
  return {
    harnessCLines: dryRun?.harnessCLines ?? -1,
    entryAsmCodeLines: dryRun?.entryAsmCodeLines ?? -1,
    maxEntryAsmCodeLines: dryRun?.maxEntryAsmCodeLines ?? -1,
    duplicateGlobals: report.symbolAudit.duplicateGlobals?.length ?? -1,
    missingExports: report.symbolAudit.missingExports?.length ?? -1,
    harnessObjectCount: report.harnessObjects?.length ?? 0,
    driverObjectNames,
    o1ModuleExports,
    noNicControlTrapped: report.noNicControl?.trapped === true,
    amuCompilerSha256: report.amuCompiler?.sha256 ?? "",
  };
}

export function buildKernelBoot(
  report: M3LiveReport,
  elf: Uint8Array,
  kotobaRepoCommit: string,
  dryRun?: M3DryRunReport,
): AiueosKernelBoot {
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
  const isV2 = dryRun !== undefined;
  return {
    host: "gad",
    accel: "kvm",
    hypervisorCommand: isV2 ? GAD_KVM_COMMAND_V2 : GAD_KVM_COMMAND,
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
    ...(isV2
      ? {
          pvhNoteBytesHex: Buffer.from(pvhNoteBytes(elf)).toString("hex"),
          tcbAudit: buildTcbAudit(report, dryRun),
        }
      : {}),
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

function syntheticKernelBoot(): AiueosKernelBoot {
  const phdrs = [
    { type: PT_LOAD, flags: PF_R | PF_X, offset: 0x1000n, vaddr: 0x100000n, filesz: 0x1000n, memsz: 0x1000n, align: 0x1000n },
    { type: PT_LOAD, flags: PF_R, offset: 0x2000n, vaddr: 0x101000n, filesz: 0x1000n, memsz: 0x1000n, align: 0x1000n },
    { type: PT_LOAD, flags: PF_R | PF_W, offset: 0x3000n, vaddr: 0x102000n, filesz: 0x1000n, memsz: 0x2000n, align: 0x1000n },
    { type: PT_NOTE, flags: PF_R, offset: 0x2000n, vaddr: 0x101000n, filesz: 20n, memsz: 20n, align: 4n },
  ];
  const b = Buffer.alloc(64 + phdrs.length * 56);
  b.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  b.writeUInt16LE(2, 16);
  b.writeUInt16LE(62, 18);
  b.writeBigUInt64LE(0x100000n, 24);
  b.writeBigUInt64LE(64n, 32);
  b.writeUInt16LE(56, 54);
  b.writeUInt16LE(phdrs.length, 56);
  phdrs.forEach((p, i) => {
    const o = 64 + i * 56;
    b.writeUInt32LE(p.type, o);
    b.writeUInt32LE(p.flags, o + 4);
    b.writeBigUInt64LE(p.offset, o + 8);
    b.writeBigUInt64LE(p.vaddr, o + 16);
    b.writeBigUInt64LE(p.vaddr, o + 24);
    b.writeBigUInt64LE(p.filesz, o + 32);
    b.writeBigUInt64LE(p.memsz, o + 40);
    b.writeBigUInt64LE(p.align, o + 48);
  });
  const note = Buffer.alloc(20);
  note.writeUInt32LE(4, 0);
  note.writeUInt32LE(4, 4);
  note.writeUInt32LE(XEN_ELFNOTE_PHYS32_ENTRY, 8);
  note.write("Xen\0", 12, "latin1");
  note.writeUInt32LE(0x100000, 16);
  return {
    host: "gad",
    accel: "kvm",
    hypervisorCommand: GAD_KVM_COMMAND_V2,
    kotobaRepoCommit: "0000000000000000000000000000000000000000",
    kernelPath: "lib/kotoba.aiueos/os/aiueos/m3-zygote-art-kernel-link",
    kernelBytes: 16384,
    kernelSha256: "0".repeat(64),
    kotobaTextBytes: 4000,
    kotobaTextSharePct: 97.5,
    pureKotobaObjects: 17,
    exports: 133,
    qemuExitCode: M3_PASS_EXIT_CODE,
    serialLog: `AIUEOS_M3_7735HS_BOOT hw_wx=4k_wp_nxe\n${M3_V2_GROUP_MARKERS.join("\n")}\n${M3_PASS_MARKER}\n`,
    elfHeaderAndPhdrsHex: b.toString("hex"),
    pvhNoteBytesHex: note.toString("hex"),
    tcbAudit: {
      harnessCLines: 0,
      entryAsmCodeLines: 210,
      maxEntryAsmCodeLines: 220,
      duplicateGlobals: 0,
      missingExports: 0,
      harnessObjectCount: 19,
      driverObjectNames: ["o1_pmm_vmm_cfree"],
      o1ModuleExports: {
        o1_pmm_vmm_pt_wx: ["o1-pte-verify-wx"],
        o1_smp_irq_sched: ["o1-irq-dispatch-step"],
        o1_gki_binder_grant_dispatch: ["o1-grant-default-deny", "o1-k296-ceiling-gate", "o1-oac-stage-verdict"],
        o1_pmm_vmm_cfree: ["o1_vma_admit_map", "o1_vma_admit_mprotect"],
      },
      noNicControlTrapped: true,
      amuCompilerSha256: "a".repeat(64),
    },
  };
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

  const badAlign = syntheticKernelBoot();
  const badHdr = Buffer.from(badAlign.elfHeaderAndPhdrsHex, "hex");
  badHdr.writeBigUInt64LE(0x201000n, 64 + 2 * 56 + 16);
  badAlign.elfHeaderAndPhdrsHex = badHdr.toString("hex");
  const alignRes = evaluateKernelLayerChecks(badAlign).find((c) => c.checkId === "kl-03-pt-load-wx-partition-rx-ro-rw");
  if (alignRes?.result !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "PT_LOAD above 0x200000 must fail kl-03.");
  }
  out.push({ checkId: "asneg-05-pt-load-unaligned-or-above-2mib", expected: "fail", actual: alignRes.result, passed: true });

  const badNote = syntheticKernelBoot();
  const noteBuf = Buffer.from(badNote.pvhNoteBytesHex!, "hex");
  noteBuf.writeUInt32LE(99, 8);
  badNote.pvhNoteBytesHex = noteBuf.toString("hex");
  const noteRes = evaluateKernelLayerChecks(badNote).find((c) => c.checkId === "kl-04-pvh-xen-phys32-entry-note");
  if (noteRes?.result !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Invalid PVH note type must fail kl-04.");
  }
  out.push({ checkId: "asneg-06-invalid-pvh-note-type", expected: "fail", actual: noteRes.result, passed: true });

  const badTcb = syntheticKernelBoot();
  badTcb.tcbAudit!.harnessCLines = 1;
  badTcb.tcbAudit!.o1ModuleExports.o1_gki_binder_grant_dispatch = [];
  const tcbChecks = evaluateKernelLayerChecks(badTcb);
  if (
    tcbChecks.find((c) => c.checkId === "kl-06-c-free-tcb-purity-and-kotoba-share")?.result !== "fail" ||
    tcbChecks.find((c) => c.checkId === "kl-07-o1-boundary-modules-and-exports")?.result !== "fail"
  ) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Non-zero C TCB or missing O1 export must fail kl-06/kl-07.");
  }
  out.push({ checkId: "asneg-07-nonzero-c-tcb-or-missing-o1-export", expected: "fail", actual: "fail", passed: true });

  const klClean = evaluateKernelLayerChecks(syntheticKernelBoot());
  if (klClean.length !== 8 || !klClean.every((c) => c.result === "pass" && c.countedAsCtsVts === false)) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "Synthetic clean kernel boot must pass all 8 kernel-layer checks with countedAsCtsVts=false.");
  }
  out.push({ checkId: "asneg-08-kernel-layer-cannot-inflate-cts-vts", expected: "countedAsCtsVts=false", actual: "countedAsCtsVts=false", passed: true });

  const v3Boot = syntheticKernelBoot();
  v3Boot.serialLog = `AIUEOS_M3_7735HS_BOOT hw_wx=4k_wp_nxe\n${M3_V3_GROUP_MARKERS.join("\n")}\n${M3_PASS_MARKER}\n`;
  const v3Hdr = Buffer.from(v3Boot.elfHeaderAndPhdrsHex, "hex");
  v3Hdr.writeBigUInt64LE(0x253000n, 64 + 2 * 56 + 16);
  v3Hdr.writeBigUInt64LE(0x253000n, 64 + 2 * 56 + 24);
  v3Hdr.writeBigUInt64LE(0x33b00n, 64 + 2 * 56 + 40);
  v3Boot.elfHeaderAndPhdrsHex = v3Hdr.toString("hex");
  const v3In = evaluateKernelLayerChecks(v3Boot, { maxLoadEnd: M3_V3_MAX_BSS_END, groupMarkers: M3_V3_GROUP_MARKERS }).find(
    (c) => c.checkId === "kl-03-pt-load-wx-partition-rx-ro-rw",
  );
  v3Hdr.writeBigUInt64LE(0x401000n, 64 + 2 * 56 + 16);
  v3Boot.elfHeaderAndPhdrsHex = v3Hdr.toString("hex");
  const v3Over = evaluateKernelLayerChecks(v3Boot, { maxLoadEnd: M3_V3_MAX_BSS_END, groupMarkers: M3_V3_GROUP_MARKERS }).find(
    (c) => c.checkId === "kl-03-pt-load-wx-partition-rx-ro-rw",
  );
  if (v3In?.result !== "pass" || v3Over?.result !== "fail") {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "v3 kl-03 must accept <=0x400000 and reject >0x400000.");
  }
  out.push({ checkId: "asneg-09-v3-pt-load-above-4mib", expected: "pass<=4MiB,fail>4MiB", actual: "pass<=4MiB,fail>4MiB", passed: true });

  let inflRefused = false;
  try {
    verifyUefiAvb2BootEvidence({
      host: "gad",
      accel: "kvm",
      kotobaRepoCommit: "0".repeat(40),
      amuRevision: "1".repeat(40),
      efiBytes: 422912,
      efiSha256: "2".repeat(64),
      testsPassed: 1,
      testsFailed: 0,
      testsSkipped: 0,
      prRefs: [...UEFI_AVB2_PR_REFS],
      countedAsCtsVts: true as unknown as false,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      hardwareGateScore: 0,
      requiresOwnerPhysicalGate: true,
    });
  } catch (e) {
    inflRefused = (e as { code?: string }).code === "ERR_PHYSICAL_GATE_VIOLATION";
  }
  if (!inflRefused) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "uefiAvb2Boot with countedAsCtsVts=true must be refused.");
  }
  out.push({ checkId: "asneg-10-v3-uefi-or-slice-cannot-inflate-cts-vts", expected: "ERR_PHYSICAL_GATE_VIOLATION", actual: "ERR_PHYSICAL_GATE_VIOLATION", passed: true });

  let v4ShortRefused = false;
  try {
    verifyDualIsaKernelSlicesV4([], undefined);
  } catch (e) {
    v4ShortRefused = (e as { code?: string }).code === "ERR_RECEIPT_BINDING_MISMATCH";
  }
  if (!v4ShortRefused) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "v4 must require all 15 Dual-ISA slices.");
  }
  out.push({ checkId: "asneg-11-v4-requires-all-15-dual-isa-slices", expected: "ERR_RECEIPT_BINDING_MISMATCH", actual: "ERR_RECEIPT_BINDING_MISMATCH", passed: true });

  let v4InflateRefused = false;
  const fakeV4Slices: DualIsaKernelSliceEvidence[] = DUAL_ISA_KERNEL_SLICE_NAMES_V4.map((moduleName, idx) => ({
    moduleName,
    prNumber: 1558 + idx,
    mergeCommitSha: "0".repeat(40),
    sourceSha256: "1".repeat(64),
    sourceLines: 600,
    harnessLines: 250,
    exportCount: 8,
    mutantCount: 10,
    liveChecks: 60,
    auditErrors: 0,
    unitTestsPassed: 3,
    unitTestsFailed: 0,
    countedAsCtsVts: false,
    physicalScorePct: 0,
    strictHardwareVerified: false,
    hardwareGateScore: 0,
    requiresOwnerPhysicalGate: true,
  }));
  try {
    verifyDualIsaKernelSlicesV4(fakeV4Slices, {
      kotobaMainCommit: DUAL_ISA_V4_KOTOBA_MAIN_COMMIT,
      pinnedAmuRevision: DUAL_ISA_V4_PINNED_AMU_REVISION,
      sliceCount: 15,
      totalLiveChecks: 900,
      totalMutantsKilled: 150,
      totalMutantsSurvived: 0,
      totalAuditErrors: 0,
      totalUnitTestsPassed: 45,
      totalUnitTestsFailed: 0,
      countedAsCtsVts: true as unknown as false,
      physicalScorePct: 0,
      strictHardwareVerified: false,
      hardwareGateScore: 0,
      requiresOwnerPhysicalGate: true,
    });
  } catch (e) {
    v4InflateRefused = (e as { code?: string }).code === "ERR_PHYSICAL_GATE_VIOLATION";
  }
  if (!v4InflateRefused) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "v4 dualIsaKernelSummary with countedAsCtsVts=true must be refused.");
  }
  out.push({ checkId: "asneg-12-v4-slice-or-summary-cannot-inflate-cts-vts", expected: "ERR_PHYSICAL_GATE_VIOLATION", actual: "ERR_PHYSICAL_GATE_VIOLATION", passed: true });
  return out;
}

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

function readBaselineGateKCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, BASELINE_GATE_K_EVIDENCE_REL), "utf8");
  return String((JSON.parse(raw) as { receiptCid?: unknown }).receiptCid);
}

function readV3BaselineReceiptCid(repoRoot: string): string {
  const raw = readFileSync(resolve(repoRoot, DEFAULT_AIUEOS_SUBJECT_V3_EVIDENCE_REL), "utf8");
  return String((JSON.parse(raw) as { receiptCid?: unknown }).receiptCid);
}

function canonicalPayload(r: AiueosSubjectPayload): AiueosSubjectPayload {
  const base: AiueosSubjectPayload = {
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
  if (
    r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2 ||
    r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3 ||
    r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4
  ) {
    base.kernelLayerChecks = r.kernelLayerChecks;
    base.kernelLayerCheckCounts = r.kernelLayerCheckCounts;
  }
  if (r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3 || r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4) {
    base.hardwareGateScore = r.hardwareGateScore;
    base.hardwareDrivers = r.hardwareDrivers;
    base.uefiAvb2Boot = r.uefiAvb2Boot;
    base.dualIsaKernelSlices = r.dualIsaKernelSlices;
  }
  if (r.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4) {
    base.v3BaselineReceiptCid = r.v3BaselineReceiptCid;
    base.dualIsaKernelSummary = r.dualIsaKernelSummary;
  }
  return base;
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
  options: {
    repoRoot?: string;
    m3Report?: M3LiveReport;
    m3DryRunReport?: M3DryRunReport;
    kernelElf?: Uint8Array;
    kotobaRepoCommit?: string;
    uefiAvb2Boot?: UefiAvb2BootEvidence;
    dualIsaKernelSlices?: DualIsaKernelSliceEvidence[];
    dualIsaKernelSummary?: DualIsaKernelSummary;
  } = {},
): AiueosSubjectReceipt {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const isV4 =
    options.dualIsaKernelSummary !== undefined ||
    options.dualIsaKernelSlices?.length === DUAL_ISA_KERNEL_SLICE_NAMES_V4.length;
  const isV3 = !isV4 && (options.uefiAvb2Boot !== undefined || options.dualIsaKernelSlices !== undefined);
  const isV3OrV4 = isV3 || isV4;
  const negative = runAiueosSubjectNegativeSelfChecks();
  const live = options.m3Report !== undefined;
  let kernelBoot: AiueosKernelBoot | null = null;
  if (live) {
    if (!options.kernelElf || !options.kotobaRepoCommit) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Live mode needs the booted kernel image and the kotoba repo commit.");
    }
    if (!options.m3DryRunReport) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Live v2/v3/v4 mode needs --dry-run-report so the TCB purity audit is recorded from measurements.");
    }
    kernelBoot = buildKernelBoot(options.m3Report!, options.kernelElf, options.kotobaRepoCommit, options.m3DryRunReport);
  }
  if (isV3) {
    verifyUefiAvb2BootEvidence(options.uefiAvb2Boot);
    verifyDualIsaKernelSlices(options.dualIsaKernelSlices);
  }
  if (isV4) {
    verifyUefiAvb2BootEvidence(options.uefiAvb2Boot);
    verifyDualIsaKernelSlicesV4(options.dualIsaKernelSlices, options.dualIsaKernelSummary);
  }
  const domains = evaluateAiueosSubject(live ? options.kernelElf! : null);
  const checkCounts = sumCounts(domains);
  const klOptions = isV3OrV4 ? { maxLoadEnd: M3_V3_MAX_BSS_END, groupMarkers: M3_V3_GROUP_MARKERS } : undefined;
  const kernelLayerChecks = evaluateKernelLayerChecks(kernelBoot, klOptions);
  const kernelLayerCheckCounts = countWidenedChecks(kernelLayerChecks);
  const obsMarkers = isV3OrV4 ? M3_V3_GROUP_MARKERS : M3_V2_GROUP_MARKERS;
  const kernelPolicyObservations = kernelBoot ? observeKernelPolicy(kernelBoot.serialLog, obsMarkers) : [];
  const per = domains.map((d) => `${d.domainId} ${d.status} ${d.counts.pass}/${d.counts.fail}/${d.counts.notRun}`).join(", ");
  const payload: AiueosSubjectPayload = {
    schema: isV4
      ? AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4
      : isV3
        ? AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3
        : AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2,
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
    ...(isV3OrV4 ? { hardwareGateScore: 0 as const, hardwareDrivers: 15 as const } : {}),
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1052", "KOTOBA-296"],
    baselineGateKReceiptCid: readBaselineGateKCid(repoRoot),
    ...(isV4 ? { v3BaselineReceiptCid: readV3BaselineReceiptCid(repoRoot) } : {}),
    kernelBoot,
    domains,
    checkCounts,
    kernelLayerChecks,
    kernelLayerCheckCounts,
    ...(isV3OrV4 ? { uefiAvb2Boot: options.uefiAvb2Boot, dualIsaKernelSlices: options.dualIsaKernelSlices } : {}),
    ...(isV4 ? { dualIsaKernelSummary: options.dualIsaKernelSummary } : {}),
    kernelPolicyObservations,
    negativeSelfChecks: { allPassed: true, count: negative.length, checks: negative },
    note: live
      ? `Gate K K1-K9 asked of AIUEOS itself: KERNEL_M3_7735HS.ELF (kotoba ${kernelBoot!.kotobaRepoCommit}, sha256 ${kernelBoot!.kernelSha256}, ${kernelBoot!.pureKotobaObjects} pure-Kotoba objects) booted on an isolated gad KVM, exit ${kernelBoot!.qemuExitCode}. CTS/VTS checks ${checkCounts.pass} pass / ${checkCounts.fail} fail / ${checkCounts.notRun} not-run (${per}); not-run is never counted. Separated kernel-layer sub-checks (countedAsCtsVts=false): ${kernelLayerCheckCounts.pass} pass / ${kernelLayerCheckCounts.fail} fail / ${kernelLayerCheckCounts.notRun} not-run.${isV4 ? ` Separated UEFI PE32+/AVB2/AB live OVMF 2024.02 KVM (amu ${options.uefiAvb2Boot!.amuRevision.slice(0, 8)}, ${options.uefiAvb2Boot!.testsPassed} pass / ${options.uefiAvb2Boot!.testsFailed} fail) and ${options.dualIsaKernelSummary!.sliceCount}/${DUAL_ISA_KERNEL_SLICE_NAMES_V4.length} zero-.bss Dual-ISA Ring-0 kernel slice audits on kotoba main ${options.dualIsaKernelSummary!.kotobaMainCommit} (${options.dualIsaKernelSummary!.totalLiveChecks} live checks, ${options.dualIsaKernelSummary!.totalMutantsKilled}/${options.dualIsaKernelSummary!.totalMutantsKilled} mutants killed, 0 survivors, ${options.dualIsaKernelSummary!.totalUnitTestsPassed}/${options.dualIsaKernelSummary!.totalUnitTestsPassed} tests, countedAsCtsVts=false).` : isV3 ? ` Separated UEFI PE32+/AVB2/AB live OVMF 2024.02 KVM (amu ${options.uefiAvb2Boot!.amuRevision.slice(0, 8)}, ${options.uefiAvb2Boot!.testsPassed} pass / ${options.uefiAvb2Boot!.testsFailed} fail) and ${options.dualIsaKernelSlices!.length}/10 zero-.bss Dual-ISA Ring-0 kernel slice audits (countedAsCtsVts=false).` : ""} The M3 self-check markers are boot observations on synthetic vectors and never count as CTS/VTS. KOTOBA-296: physicalScorePct=0, strictHardwareVerified=false, hardwareGateScore=0, hardwareDrivers=15, devicePassCounted=false, requiresOwnerPhysicalGate=true.`
      : `Gate K AIUEOS-subject dry-run: ${negative.length} fail-closed self-checks passed without contacting gad; every CTS/VTS and kernel-layer check is not-run.`,
  };
  assertNoSecretMaterialInReceipt(payload);
  return sealAiueosSubjectPayload(payload);
}

export function verifyAiueosSubjectReceipt(
  receipt: AiueosSubjectReceipt,
  options: { repoRoot?: string; requireLiveExecution?: boolean } = {},
): {
  verified: true;
  receiptCid: string;
  checkCounts: WidenedCheckCounts;
  kernelLayerCheckCounts?: WidenedCheckCounts;
} {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const isV1 = receipt?.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA;
  const isV2 = receipt?.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V2;
  const isV3 = receipt?.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V3;
  const isV4 = receipt?.schema === AIUEOS_SUBJECT_RECEIPT_SCHEMA_V4;
  const isV3OrV4 = isV3 || isV4;
  if (!receipt || (!isV1 && !isV2 && !isV3 && !isV4) || receipt.cidType !== AIUEOS_SUBJECT_RECEIPT_CID_TYPE) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_INVALID_SCHEMA", "Not a Gate K AIUEOS-subject receipt.");
  }
  assertNoSecretMaterialInReceipt(receipt);
  if (
    receipt.physicalScorePct !== 0 ||
    receipt.strictHardwareVerified !== false ||
    receipt.physicalAcceptanceClaimed !== false ||
    receipt.devicePassCounted !== false ||
    receipt.requiresOwnerPhysicalGate !== true ||
    receipt.shared6520Touched !== false ||
    (isV3OrV4 && (receipt.hardwareGateScore !== 0 || (receipt.hardwareDrivers ?? 99) > 15))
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
  if (isV4 && receipt.v3BaselineReceiptCid !== readV3BaselineReceiptCid(repoRoot)) {
    throw new CtsVtsWidenedDomainError("ERR_RECEIPT_BINDING_MISMATCH", "v3 baseline Gate K AIUEOS-subject receipt CID does not match.");
  }
  const minSelfChecks = isV4
    ? AIUEOS_SUBJECT_V4_NEGATIVE_SELF_CHECK_COUNT
    : isV3
      ? AIUEOS_SUBJECT_V3_NEGATIVE_SELF_CHECK_COUNT
      : isV2
        ? AIUEOS_SUBJECT_NEGATIVE_SELF_CHECK_COUNT
        : AIUEOS_SUBJECT_V1_NEGATIVE_SELF_CHECK_COUNT;
  if (!receipt.negativeSelfChecks?.allPassed || receipt.negativeSelfChecks.count < minSelfChecks) {
    throw new CtsVtsWidenedDomainError("ERR_NEGATIVE_SELF_CHECK_FAILED", "AIUEOS-subject receipt lacks its self-checks.");
  }
  verifySubjectDomains(receipt.domains, receipt.checkCounts);
  // Every measured result must be re-derivable from the recorded ELF headers.
  const kb = receipt.kernelBoot;
  const expected = evaluateAiueosSubject(kb ? new Uint8Array(Buffer.from(kb.elfHeaderAndPhdrsHex, "hex")) : null);
  if (JSON.stringify(expected) !== JSON.stringify(receipt.domains)) {
    throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Recorded checks do not re-derive from the recorded kernel ELF headers.");
  }
  let kernelLayerCheckCounts: WidenedCheckCounts | undefined;
  if (isV2 || isV3OrV4) {
    const klChecks = receipt.kernelLayerChecks;
    if (!Array.isArray(klChecks) || klChecks.some((c) => c.countedAsCtsVts !== false)) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Kernel-layer checks must be present with countedAsCtsVts=false.");
    }
    const expectedKl = evaluateKernelLayerChecks(
      kb,
      isV3OrV4 ? { maxLoadEnd: M3_V3_MAX_BSS_END, groupMarkers: M3_V3_GROUP_MARKERS } : undefined,
    );
    if (JSON.stringify(expectedKl) !== JSON.stringify(klChecks)) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Kernel-layer checks do not re-derive from the recorded kernel boot record.");
    }
    kernelLayerCheckCounts = countWidenedChecks(klChecks);
    if (JSON.stringify(kernelLayerCheckCounts) !== JSON.stringify(receipt.kernelLayerCheckCounts)) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "kernelLayerCheckCounts does not match kernelLayerChecks.");
    }
  }
  if (isV3) {
    verifyUefiAvb2BootEvidence(receipt.uefiAvb2Boot);
    verifyDualIsaKernelSlices(receipt.dualIsaKernelSlices);
  }
  if (isV4) {
    verifyUefiAvb2BootEvidence(receipt.uefiAvb2Boot);
    verifyDualIsaKernelSlicesV4(receipt.dualIsaKernelSlices, receipt.dualIsaKernelSummary);
  }
  if (kb) {
    if (kb.qemuExitCode !== M3_PASS_EXIT_CODE || !kb.serialLog.includes(M3_PASS_MARKER)) {
      throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "The recorded AIUEOS boot did not pass.");
    }
    const expectedMarkers = isV3OrV4 ? M3_V3_GROUP_MARKERS : isV2 ? M3_V2_GROUP_MARKERS : M3_GROUP_MARKERS;
    if (JSON.stringify(observeKernelPolicy(kb.serialLog, expectedMarkers)) !== JSON.stringify(receipt.kernelPolicyObservations)) {
      throw new CtsVtsWidenedDomainError("ERR_WIDENED_COUNT_INFLATION", "Kernel policy observations do not match the serial log.");
    }
  } else if (options.requireLiveExecution) {
    throw new CtsVtsWidenedDomainError("ERR_LIVE_EXECUTION_REQUIRED", "Committed AIUEOS-subject receipt must be a live run.");
  }
  return {
    verified: true,
    receiptCid: receipt.receiptCid,
    checkCounts: receipt.checkCounts,
    ...(kernelLayerCheckCounts ? { kernelLayerCheckCounts } : {}),
  };
}

export function runAiueosSubjectCli(argv: string[]): unknown {
  const { values: v } = parseArgs({
    args: argv,
    strict: true,
    allowPositionals: false,
    options: {
      "m3-report": { type: "string" },
      "dry-run-report": { type: "string" },
      "kernel-elf": { type: "string" },
      "kotoba-commit": { type: "string" },
      "uefi-evidence": { type: "string" },
      "dual-isa-slices": { type: "string" },
      "dual-isa-summary": { type: "string" },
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
          ...(typeof v["dry-run-report"] === "string"
            ? { m3DryRunReport: JSON.parse(readFileSync(resolve(v["dry-run-report"]), "utf8")) as M3DryRunReport }
            : {}),
          ...(typeof v["uefi-evidence"] === "string"
            ? { uefiAvb2Boot: JSON.parse(readFileSync(resolve(v["uefi-evidence"]), "utf8")) as UefiAvb2BootEvidence }
            : {}),
          ...(typeof v["dual-isa-slices"] === "string"
            ? { dualIsaKernelSlices: JSON.parse(readFileSync(resolve(v["dual-isa-slices"]), "utf8")) as DualIsaKernelSliceEvidence[] }
            : {}),
          ...(typeof v["dual-isa-summary"] === "string"
            ? { dualIsaKernelSummary: JSON.parse(readFileSync(resolve(v["dual-isa-summary"]), "utf8")) as DualIsaKernelSummary }
            : {}),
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
