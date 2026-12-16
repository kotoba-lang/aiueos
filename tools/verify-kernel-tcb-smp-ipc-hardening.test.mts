// Positive & negative unit tests for KOTOBA-1048 (dual-ISA 4-level page tables,
// SMP multi-CPU guard stacks/TLB shootdown/lock order, C/asm TCB budget) and
// KOTOBA-1049 (Ashmem zero-copy W^X/sealing/ABA + Binder/SELinux/kotoba.grant/Treble HAL).

import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";

import {
  CAP_ASHMEM_MAP,
  CAP_BINDER_CALL,
  CAP_RAW_KEY_EXPORT,
  CAP_TREBLE_HAL_CLIENT,
  F_SEAL_SHRINK,
  PROT_EXEC,
  PROT_READ,
  PROT_WRITE,
  REQUIRED_ASHMEM_HANDOFF_SEALS,
  buildAarch64Pte,
  buildX86Pte,
  runKernelTcbSmpIpcHardeningSuite,
  verifyAshmemZeroCopyHandoff,
  verifyBinderTrebleGrantSecurity,
  verifyKernelTcbBudget,
  verifyPageTableMappings,
  verifySmpClusterInvariants,
} from "./verify-kernel-tcb-smp-ipc-hardening.mts";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

describe("KOTOBA-1048 / KOTOBA-1049 Kernel TCB, Dual-ISA Page Tables, SMP & IPC Hardening", () => {
  it("runs composite hardening suite against kotoba-lang/aiueos with deterministic CIDv1 and KOTOBA-296 ceiling", () => {
    const r1 = runKernelTcbSmpIpcHardeningSuite(REPO_ROOT);
    const r2 = runKernelTcbSmpIpcHardeningSuite(REPO_ROOT);
    assert.equal(r1.allPassed, true);
    assert.equal(r1.receiptCid, r2.receiptCid);
    assert.match(r1.receiptCid, /^bafyrei[a-z2-7]{52}$/);
    assert.equal(r1.physicalScorePct, 0);
    assert.equal(r1.strictHardwareVerified, false);
    assert.equal(r1.requiresOwnerPhysicalGate, true);
    assert.equal(r1.repoScan.cAsmFileCount, 0);
  });

  it("refuses x86_64 and AArch64 W^X, user/kernel leaks, null-page mapping, and ASID/PCID collisions", () => {
    // x86_64 W^X violation (RW=1, NX=0)
    const x86Wx = verifyPageTableMappings([
      {
        arch: "x86_64",
        va: 0x400000n,
        pte: buildX86Pte({ physAddr: 0x200000n, writable: true, executable: true, user: true }),
        regionKind: "user-data",
        asidOrPcid: 1,
        ownerPid: 10,
        tlbEpoch: 1,
      },
    ]);
    assert.equal(x86Wx.ok, false);
    assert.equal(x86Wx.code, "EKERN_WX_VIOLATION");

    // AArch64 missing PXN on user-accessible executable page
    const a64Pxn = verifyPageTableMappings([
      {
        arch: "aarch64",
        va: 0x400000n,
        pte: buildAarch64Pte({
          physAddr: 0x40200000n,
          writable: false,
          kernelExec: true,
          userExec: true,
          user: true,
        }),
        regionKind: "user-text",
        asidOrPcid: 2,
        ownerPid: 20,
        tlbEpoch: 1,
      },
    ]);
    assert.equal(a64Pxn.ok, false);
    assert.equal(a64Pxn.code, "EKERN_USER_KERNEL_LEAK");

    // Null page mapped
    const nullPage = verifyPageTableMappings([
      {
        arch: "x86_64",
        va: 0n,
        pte: buildX86Pte({ physAddr: 0x1000n, writable: false, executable: false, user: true }),
        regionKind: "user-data",
        asidOrPcid: 3,
        ownerPid: 30,
        tlbEpoch: 1,
      },
    ]);
    assert.equal(nullPage.ok, false);
    assert.equal(nullPage.code, "EKERN_NULL_PAGE_MAPPED");

    // Cross-PID ASID collision at same TLB epoch
    const asidCollision = verifyPageTableMappings([
      {
        arch: "aarch64",
        va: 0x400000n,
        pte: buildAarch64Pte({
          physAddr: 0x40200000n,
          writable: false,
          kernelExec: false,
          userExec: true,
          user: true,
        }),
        regionKind: "user-text",
        asidOrPcid: 7,
        ownerPid: 100,
        tlbEpoch: 5,
      },
      {
        arch: "aarch64",
        va: 0x400000n,
        pte: buildAarch64Pte({
          physAddr: 0x40300000n,
          writable: false,
          kernelExec: false,
          userExec: true,
          user: true,
        }),
        regionKind: "user-text",
        asidOrPcid: 7,
        ownerPid: 101,
        tlbEpoch: 5,
      },
    ]);
    assert.equal(asidCollision.ok, false);
    assert.equal(asidCollision.code, "EKERN_ASID_COLLISION");
  });

  it("refuses SMP duplicate APIC/MPIDR IDs, overlapping stacks, missing guard pages, stale TLB shootdown, and lock inversions", () => {
    const baseCpu0 = {
      cpuId: 0,
      hwId: 0,
      online: true,
      stackBottomVa: 0xffff900000010000n,
      stackTopVa: 0xffff900000018000n,
      lowerGuardUnmapped: true,
      upperGuardUnmapped: true,
      ackedTlbEpoch: 9,
      lockAcquireSequence: ["mm_lock", "sched_lock"] as const,
    };

    const dupApic = verifySmpClusterInvariants({
      globalTlbEpoch: 9,
      cpus: [
        baseCpu0,
        {
          ...baseCpu0,
          cpuId: 1,
          hwId: 0,
          stackBottomVa: 0xffff900000030000n,
          stackTopVa: 0xffff900000038000n,
        },
      ],
    });
    assert.equal(dupApic.code, "EKERN_SMP_DUPLICATE_APIC");

    const overlap = verifySmpClusterInvariants({
      globalTlbEpoch: 9,
      cpus: [
        baseCpu0,
        {
          ...baseCpu0,
          cpuId: 1,
          hwId: 2,
          stackBottomVa: 0xffff900000018000n, // collides with cpu0 upper guard page
          stackTopVa: 0xffff900000020000n,
        },
      ],
    });
    assert.equal(overlap.code, "EKERN_SMP_STACK_OVERLAP");

    const staleTlb = verifySmpClusterInvariants({
      globalTlbEpoch: 9,
      cpus: [{ ...baseCpu0, ackedTlbEpoch: 8 }],
    });
    assert.equal(staleTlb.code, "EKERN_SMP_TLB_SHOOTDOWN_STALE");

    const lockInv = verifySmpClusterInvariants({
      globalTlbEpoch: 9,
      cpus: [{ ...baseCpu0, lockAcquireSequence: ["sched_lock", "mm_lock"] }],
    });
    assert.equal(lockInv.code, "EKERN_SMP_LOCK_ORDER_INVERSION");
  });

  it("enforces C/asm TCB budget ceiling and forbids Hermes/Linux-VM/Otehon runtime fallbacks", () => {
    const overBudget = verifyKernelTcbBudget({
      cAsmFileCount: 12,
      cAsmTotalLoc: 900,
      kotobaModuleCount: 20,
      cAsmLocCeiling: 512,
      runtimeProviders: ["kotoba-oac"],
    });
    assert.equal(overBudget.code, "EKERN_TCB_BUDGET_EXCEEDED");

    const forbidden = verifyKernelTcbBudget({
      cAsmFileCount: 0,
      cAsmTotalLoc: 0,
      kotobaModuleCount: 20,
      runtimeProviders: ["kotoba-oac", "awai-vm-linux"],
    });
    assert.equal(forbidden.code, "EKERN_FORBIDDEN_RUNTIME_FALLBACK");
  });

  it("enforces Ashmem zero-copy sealing/W^X/ABA and Binder+SELinux<->kotoba.grant+Treble HAL isolation", () => {
    const wxAshmem = verifyAshmemZeroCopyHandoff({
      regionBytes: 4096,
      seals: REQUIRED_ASHMEM_HANDOFF_SEALS,
      requestedProt: PROT_READ | PROT_WRITE | PROT_EXEC,
      senderUid: 1000,
      receiverUid: 1000,
      handleGeneration: 1,
      currentGeneration: 1,
      grantCapMask: CAP_ASHMEM_MAP,
    });
    assert.equal(wxAshmem.code, "EIPC_ASHMEM_WX_EACCES");

    const unsealed = verifyAshmemZeroCopyHandoff({
      regionBytes: 4096,
      seals: F_SEAL_SHRINK,
      requestedProt: PROT_READ,
      senderUid: 1000,
      receiverUid: 1001,
      handleGeneration: 1,
      currentGeneration: 1,
      grantCapMask: CAP_ASHMEM_MAP,
    });
    assert.equal(unsealed.code, "EIPC_ASHMEM_UNSEALED");

    const staleGen = verifyAshmemZeroCopyHandoff({
      regionBytes: 4096,
      seals: REQUIRED_ASHMEM_HANDOFF_SEALS,
      requestedProt: PROT_READ,
      senderUid: 1000,
      receiverUid: 1001,
      handleGeneration: 1,
      currentGeneration: 2,
      grantCapMask: CAP_ASHMEM_MAP,
    });
    assert.equal(staleGen.code, "EIPC_ASHMEM_STALE_GENERATION_EBADF");

    const permissive = verifyBinderTrebleGrantSecurity({
      selinuxMode: "Permissive",
      callerDomain: "system_server",
      targetPartition: "vendor",
      targetInterface: "android.hardware.power.IPower/default",
      vintfManifestDeclared: true,
      subjectCaps: CAP_BINDER_CALL,
      objectCaps: CAP_BINDER_CALL,
      operationCaps: CAP_BINDER_CALL,
      policyCaps: CAP_BINDER_CALL,
      runtimeCaps: CAP_BINDER_CALL,
      requiredCap: CAP_BINDER_CALL,
      egressMode: "off",
      requestsRawKeyExport: false,
    });
    assert.equal(permissive.code, "EIPC_SELINUX_NOT_ENFORCING");

    const vndkLeak = verifyBinderTrebleGrantSecurity({
      selinuxMode: "Enforcing",
      callerDomain: "app",
      targetPartition: "vendor",
      targetInterface: "vendor.awai.gpu.IGpuDirect/default",
      vintfManifestDeclared: false,
      subjectCaps: CAP_TREBLE_HAL_CLIENT,
      objectCaps: CAP_TREBLE_HAL_CLIENT,
      operationCaps: CAP_TREBLE_HAL_CLIENT,
      policyCaps: CAP_TREBLE_HAL_CLIENT,
      runtimeCaps: CAP_TREBLE_HAL_CLIENT,
      requiredCap: CAP_TREBLE_HAL_CLIENT,
      egressMode: "off",
      requestsRawKeyExport: false,
    });
    assert.equal(vndkLeak.code, "EIPC_TREBLE_VNDK_VIOLATION");

    const grantDeny = verifyBinderTrebleGrantSecurity({
      selinuxMode: "Enforcing",
      callerDomain: "system_server",
      targetPartition: "system",
      targetInterface: "activity",
      vintfManifestDeclared: true,
      subjectCaps: CAP_BINDER_CALL,
      objectCaps: CAP_BINDER_CALL,
      operationCaps: CAP_BINDER_CALL,
      policyCaps: 0,
      runtimeCaps: CAP_BINDER_CALL,
      requiredCap: CAP_BINDER_CALL,
      egressMode: "off",
      requestsRawKeyExport: false,
    });
    assert.equal(grantDeny.code, "EIPC_GRANT_INTERSECTION_DENY");

    const rawKeyExport = verifyBinderTrebleGrantSecurity({
      selinuxMode: "Enforcing",
      callerDomain: "system_server",
      targetPartition: "system",
      targetInterface: "android.system.keystore2.IKeystoreService/default",
      vintfManifestDeclared: true,
      subjectCaps: CAP_RAW_KEY_EXPORT,
      objectCaps: CAP_RAW_KEY_EXPORT,
      operationCaps: CAP_RAW_KEY_EXPORT,
      policyCaps: CAP_RAW_KEY_EXPORT,
      runtimeCaps: CAP_RAW_KEY_EXPORT,
      requiredCap: CAP_RAW_KEY_EXPORT,
      egressMode: "off",
      requestsRawKeyExport: true,
    });
    assert.equal(rawKeyExport.code, "EIPC_CREDENTIAL_KEY_EXPORT_FORBIDDEN");
  });
});
