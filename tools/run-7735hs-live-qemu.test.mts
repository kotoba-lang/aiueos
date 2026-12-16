import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

import {
  detectHostQemuTooling,
  loadAndValidateDistributionProfile,
  type HostQemuTooling,
} from "./p5-7735hs-accept.mts";
import {
  assertNoPhysicalPromotion,
  assertStrict512eSectorGeometry,
  buildSparse512eGptDiskImage,
  computeCrc32,
  decodeUefiGuid,
  encodeUefiGuid,
  EXPECTED_NVME_SERIAL,
  formatCrc32Hex,
  LiveQemuError,
  parseLiveQemuCliArgs,
  parseQmpBlockDevices,
  parseQmpPciTopology,
  run7735hsLiveQemu,
  sanitizeSerialOutput,
  verifySparse512eGptDiskImage,
  type LiveQemuExecutionTelemetry,
  type LiveQemuReceiptOutput,
} from "./run-7735hs-live-qemu.mts";

const REPO_ROOT = resolve(dirname(import.meta.filename), "..");
const RUNNER_PATH = resolve(REPO_ROOT, "tools/run-7735hs-live-qemu.mts");
const EVIDENCE_PATH = resolve(REPO_ROOT, "docs/evidence/7735hs-live-qemu-20261215.json");

const MOCK_TOOLING_READY: HostQemuTooling = {
  qemuBinary: "/opt/homebrew/bin/qemu-system-x86_64",
  qemuVersion: "QEMU emulator version 11.1.3",
  ovmfCodePath: "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
  readyForLocalQemuRun: true,
};

function expectLiveQemuError(fn: () => unknown, expectedCode: string): void {
  assert.throws(
    fn,
    (err: unknown) => {
      assert.ok(
        err instanceof LiveQemuError,
        `expected LiveQemuError(${expectedCode}), got ${String(err)}`,
      );
      assert.equal(err.code, expectedCode);
      return true;
    },
    `expected LiveQemuError(${expectedCode})`,
  );
}

test("IEEE CRC32 standard vector and UEFI mixed-endian GUID round-trip", () => {
  // Standard IEEE 802.3 CRC32 test vector: ASCII "123456789" -> 0xcbf43926
  const crc = computeCrc32(Buffer.from("123456789", "ascii"));
  assert.equal(crc, 0xcbf43926);
  assert.equal(formatCrc32Hex(crc), "0xcbf43926");

  const guid = "DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D";
  const encoded = encodeUefiGuid(guid);
  assert.equal(encoded.length, 16);
  // First 4 bytes are little-endian Data1 (0F 77 8E DE)
  assert.deepEqual(Array.from(encoded.subarray(0, 4)), [0x0f, 0x77, 0x8e, 0xde]);
  assert.equal(decodeUefiGuid(encoded), guid);

  expectLiveQemuError(() => encodeUefiGuid("not-a-guid"), "ERR_INVALID_GUID");
});

test("sparse 512e 14-partition GPT builder creates valid MBR + Primary/Backup GPT + FAT32 EFI and detects corruption", () => {
  const bundle = loadAndValidateDistributionProfile(REPO_ROOT);
  const workDir = mkdtempSync(join(tmpdir(), "aiueos-gpt-test-"));
  const imgPath = join(workDir, "test-512e.img");

  try {
    const summary = buildSparse512eGptDiskImage(imgPath, {
      diskBytes: bundle.hardware.storage.diskBytes,
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      diskGuid: bundle.hardware.storage.gpt.diskGuid,
      partitions: bundle.hardware.storage.gpt.partitions,
      scaleIfSparseUnsupported: true,
    });

    assert.equal(summary.valid, true);
    assert.equal(summary.logicalSectorBytes, 512);
    assert.equal(summary.physicalSectorBytes, 4096);
    assert.equal(summary.protectiveMbrValid, true);
    assert.equal(summary.primaryHeaderLba, 1);
    assert.equal(summary.backupHeaderLba, summary.totalSectors - 1);
    assert.equal(summary.primaryBackupArraysEqual, true);
    assert.equal(summary.partitionCount, 14);
    assert.equal(summary.diskGuid, bundle.hardware.storage.gpt.diskGuid);
    assert.equal(summary.efiFat32Formatted, true);
    assert.equal(summary.efiVolumeLabel, "AIUEOS_EFI");
    // Sparse image must not bloat disk (allocated bytes << 16 MiB for a 256 GiB virtual disk)
    assert.ok(
      summary.allocatedBytes < 16 * 1024 * 1024,
      `expected sparse allocatedBytes < 16 MiB, got ${summary.allocatedBytes}`,
    );

    const names = summary.partitions.map((p) => p.name);
    assert.deepEqual(names, [
      "EFI",
      "super",
      "misc",
      "persist",
      "awai_ab_metadata",
      "firmware",
      "vendor_boot_a",
      "vendor_boot_b",
      "boot_a",
      "boot_b",
      "vbmeta_a",
      "vbmeta_b",
      "userdata",
      "awai_boot_state",
    ]);

    // Tamper 1 byte in Primary GPT header -> CRC32 verification MUST fail closed
    const fd = openSync(imgPath, "r+");
    try {
      writeSync(fd, Buffer.from([0xff]), 0, 1, 512 + 40);
    } finally {
      closeSync(fd);
    }

    expectLiveQemuError(
      () =>
        verifySparse512eGptDiskImage(
          imgPath,
          bundle.hardware.storage.gpt.partitions,
          bundle.hardware.storage.gpt.diskGuid,
          4096,
          summary.geometryMode,
        ),
      "ERR_GPT_VERIFY_FAILED",
    );

    // 4Kn (logicalSectorBytes = 4096) MUST be rejected fail-closed
    expectLiveQemuError(
      () =>
        buildSparse512eGptDiskImage(join(workDir, "bad-4kn.img"), {
          diskBytes: bundle.hardware.storage.diskBytes,
          logicalSectorBytes: 4096,
          physicalSectorBytes: 4096,
          diskGuid: bundle.hardware.storage.gpt.diskGuid,
          partitions: bundle.hardware.storage.gpt.partitions,
        }),
      "ERR_SECTOR_SIZE_NOT_512E",
    );

    // Overlapping partitions MUST be rejected fail-closed
    const overlapping = bundle.hardware.storage.gpt.partitions.map((p, idx) =>
      idx === 1 ? { ...p, firstLba: 2048 } : p,
    );
    expectLiveQemuError(
      () =>
        buildSparse512eGptDiskImage(join(workDir, "overlap.img"), {
          diskBytes: bundle.hardware.storage.diskBytes,
          logicalSectorBytes: 512,
          physicalSectorBytes: 4096,
          diskGuid: bundle.hardware.storage.gpt.diskGuid,
          partitions: overlapping,
        }),
      "ERR_GPT_LAYOUT_INVALID",
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("QMP PCI topology, block device, and serial output parsers verify required devices and detect omissions", () => {
  const fullPci = parseQmpPciTopology([
    {
      bus: 0,
      devices: [
        { slot: 0, function: 0, class_info: { class: 0x0600, desc: "Host bridge" }, id: { vendor: 0x8086, device: 0x29c0 } },
        { slot: 2, function: 0, class_info: { class: 0x0108 }, id: { vendor: 0x1b36, device: 0x0010 } },
        { slot: 3, function: 0, class_info: { class: 0x0200, desc: "Ethernet controller" }, id: { vendor: 0x8086, device: 0x10d3 } },
        { slot: 4, function: 0, class_info: { class: 0x0380, desc: "Display controller" }, id: { vendor: 0x1234, device: 0x1111 } },
      ],
    },
  ]);
  assert.equal(fullPci.allRequiredDevicesPresent, true);
  assert.equal(fullPci.hasQ35HostBridge, true);
  assert.equal(fullPci.hasNvmeController, true);
  assert.equal(fullPci.hasE1000eNic, true);
  assert.equal(fullPci.hasGopOrVgaDisplay, true);
  assert.equal(fullPci.deviceCount, 4);

  // Missing NVMe must yield allRequiredDevicesPresent = false
  const missingNvme = parseQmpPciTopology([
    {
      bus: 0,
      devices: [
        { slot: 0, function: 0, class_info: { class: 0x0600, desc: "Host bridge" }, id: { vendor: 0x8086, device: 0x29c0 } },
        { slot: 3, function: 0, class_info: { class: 0x0200, desc: "Ethernet controller" }, id: { vendor: 0x8086, device: 0x10d3 } },
        { slot: 4, function: 0, class_info: { class: 0x0300, desc: "VGA controller" }, id: { vendor: 0x1234, device: 0x1111 } },
      ],
    },
  ]);
  assert.equal(missingNvme.hasNvmeController, false);
  assert.equal(missingNvme.allRequiredDevicesPresent, false);

  const blocks = parseQmpBlockDevices([
    {
      device: "pflash0",
      qdev: "/machine/system.flash0",
      inserted: { drv: "raw", ro: true, image: { "virtual-size": 3653632, "actual-size": 3653632 } },
    },
    {
      device: "nvme0",
      qdev: "/machine/peripheral-anon/device[0]",
      inserted: { drv: "raw", ro: false, image: { "virtual-size": 256060514304, "actual-size": 2203648 } },
    },
  ]);
  assert.equal(blocks.hasOvmfPflashReadOnly, true);
  assert.equal(blocks.hasNvme0Raw, true);
  assert.equal(blocks.nvme0VirtualSizeBytes, 256060514304);

  const serial = sanitizeSerialOutput(
    Buffer.from(
      `\u001b[2J\u001b[01;01HBdsDxe: failed to load Boot0001 "UEFI QEMU NVMe Ctrl ${EXPECTED_NVME_SERIAL} 1" from PciRoot(0x0)/Pci(0x2,0x0)/NVMe(0x1,00-00-00-00-00-00-00-00): Not Found\r\n>>Start PXE over IPv4.`,
      "utf8",
    ),
  );
  assert.equal(serial.captured, true);
  assert.equal(serial.ovmfBdsObserved, true);
  assert.equal(serial.nvmeBootEntryObserved, true);
  assert.equal(serial.pxeFallbackObserved, true);
  assert.ok(!serial.excerpt.includes("\u001b"));
  assert.equal(serial.sha256.length, 64);
});

test("KOTOBA-296 anti-conflation & fail-closed CLI guards reject physical promotion, 4Kn, retired linux VM, and physical hosts", () => {
  expectLiveQemuError(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "device",
        physicalScorePct: 0,
        strictHardwareVerified: false,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    "ERR_EVIDENCE_CONFLATION",
  );
  expectLiveQemuError(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "qemu",
        physicalScorePct: 10,
        strictHardwareVerified: false,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    "ERR_EVIDENCE_CONFLATION",
  );
  expectLiveQemuError(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "qemu",
        physicalScorePct: 0,
        strictHardwareVerified: true,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: true,
      }),
    "ERR_EVIDENCE_CONFLATION",
  );
  expectLiveQemuError(
    () =>
      assertNoPhysicalPromotion({
        evidenceLevel: "qemu",
        physicalScorePct: 0,
        strictHardwareVerified: false,
        physicalAcceptanceClaimed: false,
        requiresOwnerPhysicalGate: false,
      }),
    "ERR_EVIDENCE_CONFLATION",
  );

  expectLiveQemuError(() => assertStrict512eSectorGeometry(4096, 4096, "test"), "ERR_SECTOR_SIZE_NOT_512E");

  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--logical-sector-bytes", "4096"]), "ERR_SECTOR_SIZE_NOT_512E");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--vm-kind", "awai-vm-linux"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--linux-vm"]), "ERR_RETIRED_LINUX_VM_PREMISE");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--allow-otehon-fallback"]), "ERR_OTEHON_RUNTIME_FALLBACK");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--count-qemu-as-physical"]), "ERR_EVIDENCE_CONFLATION");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--strict-hardware-verified"]), "ERR_EVIDENCE_CONFLATION");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--skip-owner-physical-gate"]), "ERR_EVIDENCE_CONFLATION");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--physical-score-pct", "1"]), "ERR_EVIDENCE_CONFLATION");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--out", "7735hs-609d34.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--out", "10.10.10.99.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--out", "glkvm.local.json"]), "ERR_FORBIDDEN_PHYSICAL_HOST");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--live", "--dry-run"]), "ERR_CONFLICTING_MODES");
  expectLiveQemuError(() => parseLiveQemuCliArgs([]), "ERR_MISSING_MODE");
  expectLiveQemuError(() => parseLiveQemuCliArgs(["--dry-run", "--bogus-flag"]), "ERR_UNKNOWN_FLAG");
});

test("--dry-run produces reproducible DAG-CBOR CIDv1 without invoking QEMU and cleans up temp dir", async () => {
  const beforeTmp = new Set(
    readdirSync(tmpdir()).filter((n) => n.startsWith("aiueos-7735hs-live-qemu-")),
  );

  const run1 = await run7735hsLiveQemu(["--dry-run"], {
    repoRoot: REPO_ROOT,
    detectQemuFn: () => MOCK_TOOLING_READY,
  });
  const run2 = await run7735hsLiveQemu(["--dry-run"], {
    repoRoot: REPO_ROOT,
    detectQemuFn: () => MOCK_TOOLING_READY,
  });

  assert.match(run1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.equal(run1.receiptCid, run2.receiptCid);
  assert.equal(run1.dagCborSha256, run2.dagCborSha256);
  assert.equal(run1.mode, "dry-run");
  assert.equal(run1.evidenceLevel, "qemu");
  assert.equal(run1.physicalScorePct, 0);
  assert.equal(run1.strictHardwareVerified, false);
  assert.equal(run1.physicalAcceptanceClaimed, false);
  assert.equal(run1.requiresOwnerPhysicalGate, true);
  assert.equal(run1.liveExecution.executed, false);
  assert.equal(run1.liveExecution.status, "dry-run-verified");
  assert.equal(run1.nvme512eGpt.partitionCount, 14);
  assert.equal(run1.nvme512eGpt.logicalSectorBytes, 512);
  assert.equal(run1.dryRunSelfChecks.rejected4KnSectorSize, true);
  assert.equal(run1.dryRunSelfChecks.rejectedRetiredLinuxVm, true);
  assert.equal(run1.dryRunSelfChecks.rejectedPhysicalScorePromotion, true);
  assert.equal(run1.dryRunSelfChecks.qmpParserSelfCheckPassed, true);
  assert.match(run1.crossVerification.manifestCid, /^bafyrei[a-z2-7]{52}$/);
  assert.match(run1.crossVerification.p5AcceptReceiptCid, /^bafyrei[a-z2-7]{52}$/);
  assert.match(run1.crossVerification.qemuOracleReceiptCid, /^bafyrei[a-z2-7]{52}$/);

  const afterTmp = readdirSync(tmpdir()).filter(
    (n) => n.startsWith("aiueos-7735hs-live-qemu-") && !beforeTmp.has(n),
  );
  assert.deepEqual(afterTmp, [], "ephemeral temp directories must be removed in finally");
});

test("--live codepath integrates QMP telemetry, enforces physicalScorePct=0, and cleans up temp disk", async () => {
  let observedDiskExistsDuringRun = false;
  let observedDiskPath = "";

  const mockTelemetry: LiveQemuExecutionTelemetry = {
    executed: true,
    status: "live-qmp-verified",
    qemuBinary: MOCK_TOOLING_READY.qemuBinary!,
    qemuVersion: MOCK_TOOLING_READY.qemuVersion,
    ovmfCodePath: MOCK_TOOLING_READY.ovmfCodePath!,
    cpuModelUsed: "max",
    qemuCommand: [MOCK_TOOLING_READY.qemuBinary!, "-machine", "q35"],
    qmpGreetingQemuVersion: "11.1.3",
    qmpVmStatus: "running",
    qmpVmRunning: true,
    qmpQuitIssued: true,
    qemuExitCode: 0,
    pciTopology: parseQmpPciTopology([
      {
        bus: 0,
        devices: [
          { slot: 0, function: 0, class_info: { class: 0x0600, desc: "Host bridge" }, id: { vendor: 0x8086, device: 0x29c0 } },
          { slot: 2, function: 0, class_info: { class: 0x0108 }, id: { vendor: 0x1b36, device: 0x0010 } },
          { slot: 3, function: 0, class_info: { class: 0x0200, desc: "Ethernet controller" }, id: { vendor: 0x8086, device: 0x10d3 } },
          { slot: 4, function: 0, class_info: { class: 0x0380, desc: "Display controller" }, id: { vendor: 0x1234, device: 0x1111 } },
        ],
      },
    ]),
    blockDevices: parseQmpBlockDevices([
      { device: "pflash0", inserted: { drv: "raw", ro: true, image: { "virtual-size": 3653632, "actual-size": 3653632 } } },
      { device: "nvme0", inserted: { drv: "raw", ro: false, image: { "virtual-size": 256060514304, "actual-size": 2203648 } } },
    ]),
    serial: sanitizeSerialOutput(
      Buffer.from(
        `BdsDxe: failed to load Boot0001 "UEFI QEMU NVMe Ctrl ${EXPECTED_NVME_SERIAL} 1" from PciRoot(0x0)/Pci(0x2,0x0)/NVMe(0x1,00-00-00-00-00-00-00-00): Not Found\n>>Start PXE over IPv4.`,
        "utf8",
      ),
    ),
  };

  // Use a real existing file as ovmf override so test works even on machines without local QEMU/OVMF
  const result = await run7735hsLiveQemu(
    ["--live", "--qemu-bin", process.execPath, "--ovmf", RUNNER_PATH],
    {
      repoRoot: REPO_ROOT,
      detectQemuFn: () => MOCK_TOOLING_READY,
      executeLiveFn: async ({ diskImagePath }) => {
        observedDiskPath = diskImagePath;
        observedDiskExistsDuringRun = existsSync(diskImagePath);
        return mockTelemetry;
      },
    },
  );

  assert.equal(observedDiskExistsDuringRun, true);
  assert.equal(existsSync(observedDiskPath), false, "ephemeral disk must be removed after run");
  assert.equal(result.mode, "live");
  assert.equal(result.evidenceLevel, "qemu");
  assert.equal(result.physicalScorePct, 0);
  assert.equal(result.strictHardwareVerified, false);
  assert.equal(result.requiresOwnerPhysicalGate, true);
  assert.equal(result.liveExecution.executed, true);
  assert.equal(result.liveExecution.pciTopology.allRequiredDevicesPresent, true);
  assert.equal(result.liveExecution.serial.ovmfBdsObserved, true);
  assert.match(result.receiptCid, /^bafyrei[a-z2-7]{52}$/);
});

test("CLI subprocess supports --dry-run and rejects prohibited flags fail-closed", () => {
  const out = execFileSync(process.execPath, [RUNNER_PATH, "--dry-run"], {
    encoding: "utf8",
    cwd: REPO_ROOT,
  });
  const parsed = JSON.parse(out) as LiveQemuReceiptOutput;
  assert.equal(parsed.mode, "dry-run");
  assert.equal(parsed.evidenceLevel, "qemu");
  assert.equal(parsed.physicalScorePct, 0);
  assert.equal(parsed.strictHardwareVerified, false);
  assert.equal(parsed.requiresOwnerPhysicalGate, true);
  assert.match(parsed.receiptCid, /^bafyrei[a-z2-7]{52}$/);

  assert.throws(() => {
    execFileSync(process.execPath, [RUNNER_PATH, "--dry-run", "--physical-score-pct", "50"], {
      encoding: "utf8",
      cwd: REPO_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
  });
});

test("real live QEMU + EDK2 OVMF smoke (runs when local qemu-system-x86_64 and OVMF are present)", async (t) => {
  const tooling = detectHostQemuTooling();
  if (!tooling.readyForLocalQemuRun) {
    t.skip("Local qemu-system-x86_64 or EDK2 OVMF not installed on this runner.");
    return;
  }

  const live = await run7735hsLiveQemu(["--live", "--max-wait-ms", "90000"], {
    repoRoot: REPO_ROOT,
  });
  assert.equal(live.mode, "live");
  assert.equal(live.evidenceLevel, "qemu");
  assert.equal(live.physicalScorePct, 0);
  assert.equal(live.strictHardwareVerified, false);
  assert.equal(live.physicalAcceptanceClaimed, false);
  assert.equal(live.requiresOwnerPhysicalGate, true);
  assert.equal(live.liveExecution.executed, true);
  assert.equal(live.liveExecution.status, "live-qmp-verified");
  assert.equal(live.liveExecution.qmpQuitIssued, true);
  assert.equal(live.liveExecution.pciTopology.allRequiredDevicesPresent, true);
  assert.equal(live.liveExecution.blockDevices.hasOvmfPflashReadOnly, true);
  assert.equal(live.liveExecution.blockDevices.hasNvme0Raw, true);
  assert.equal(live.liveExecution.serial.ovmfBdsObserved, true);
  assert.equal(live.liveExecution.serial.nvmeBootEntryObserved, true);
  assert.match(live.receiptCid, /^bafyrei[a-z2-7]{52}$/);
});

test("committed live QEMU/OVMF evidence receipt preserves KOTOBA-296 anti-conflation invariants", (t) => {
  if (!existsSync(EVIDENCE_PATH)) {
    t.skip("Evidence artifact docs/evidence/7735hs-live-qemu-20261215.json not yet generated.");
    return;
  }
  const receipt = JSON.parse(readFileSync(EVIDENCE_PATH, "utf8")) as LiveQemuReceiptOutput;
  assert.equal(receipt.schema, "aiueos.7735hs-live-qemu-ovmf-receipt.v1");
  assert.equal(receipt.mode, "live");
  assert.equal(receipt.evidenceLevel, "qemu");
  assert.equal(receipt.physicalScorePct, 0);
  assert.equal(receipt.strictHardwareVerified, false);
  assert.equal(receipt.physicalAcceptanceClaimed, false);
  assert.equal(receipt.requiresOwnerPhysicalGate, true);
  assert.equal(receipt.vmKind, "awai-vm-android");
  assert.equal(receipt.noAospRuntimeFallback, true);
  assert.equal(receipt.runtimeFallbackToLineageOs, false);
  assert.equal(receipt.noLinuxVmPremise, true);
  assert.equal(receipt.nvme512eGpt.partitionCount, 14);
  assert.equal(receipt.nvme512eGpt.logicalSectorBytes, 512);
  assert.equal(receipt.nvme512eGpt.valid, true);
  assert.equal(receipt.liveExecution.executed, true);
  assert.equal(receipt.liveExecution.pciTopology.allRequiredDevicesPresent, true);
  assert.equal(receipt.liveExecution.blockDevices.hasOvmfPflashReadOnly, true);
  assert.equal(receipt.liveExecution.blockDevices.hasNvme0Raw, true);
  assert.equal(receipt.liveExecution.serial.ovmfBdsObserved, true);
  assert.match(receipt.receiptCid, /^bafyrei[a-z2-7]{52}$/);
});
