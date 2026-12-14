import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";

import { computeDagCborCidV1, type DagCborValue } from "./aosp-oracle-harness.mts";
import type {
  CuttlefishSurfaceSpec,
  DistributionProfileSpec,
  GptPartitionSpec,
  Hardware7735hsSpec,
  ScorecardCanonicalRow,
} from "./p5-7735hs-accept.mts";

export class ManifestBuilderError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ManifestBuilderError";
    this.code = code;
  }
}

export const EXPECTED_DISK_BYTES = 256_060_514_304;
export const EXPECTED_LOGICAL_SECTOR_BYTES = 512;
export const EXPECTED_PHYSICAL_SECTOR_BYTES = 4096;
export const EXPECTED_TOTAL_LOGICAL_SECTORS = EXPECTED_DISK_BYTES / EXPECTED_LOGICAL_SECTOR_BYTES;
export const EXPECTED_GPT_PARTITION_COUNT = 14;
export const EXPECTED_SCORECARD_ROW_COUNT = 55;
export const EXPECTED_SCORECARD_WEIGHT_SUM = 100;
export const EXPECTED_CUTTLEFISH_LAYER_COUNT = 10;
export const EXPECTED_CUTTLEFISH_LAYER_WEIGHT_BP = 1000;
export const EXPECTED_LINEAGE24_SURFACE_COUNT = 36;

export const EXPECTED_SECURE_BOOT_KEYS = ["PK-v1", "KEK-v1", "db-v1", "db-v2"] as const;

export const EXPECTED_YELLOW_CARP_BLOBS = [
  "amdgpu/yellow_carp_asd.bin",
  "amdgpu/yellow_carp_ce.bin",
  "amdgpu/yellow_carp_dmcub.bin",
  "amdgpu/yellow_carp_me.bin",
  "amdgpu/yellow_carp_mec.bin",
  "amdgpu/yellow_carp_mec2.bin",
  "amdgpu/yellow_carp_pfp.bin",
  "amdgpu/yellow_carp_rlc.bin",
  "amdgpu/yellow_carp_sdma.bin",
  "amdgpu/yellow_carp_ta.bin",
  "amdgpu/yellow_carp_toc.bin",
  "amdgpu/yellow_carp_vcn.bin",
] as const;

export const EXPECTED_NIC_DRIVERS = ["r8169", "e1000e", "igc"] as const;

const RETIRED_LINUX_VM_TOKENS = ["awai-vm-linux", "lima-linux", "linux-vm", "linux-guest"];

export interface Lineage24DifferentialSurface {
  id: string;
  layer: string;
  parentSurfaceId: string;
  title: string;
  otehonOracleRef: string;
  oracleVectorFamily: string | null;
  mappedScorecardRows: string[];
  status: "unverified";
  requiresOwnerPhysicalGate: true;
  physicalScorePct: 0;
}

export const CANONICAL_LINEAGE24_VERIFICATION_SURFACES: readonly Lineage24DifferentialSurface[] = [
  // L0: UEFI Secure Boot + AVB 2.0 + 14-part A/B boot_control (4 surfaces)
  {
    id: "L0.1-uefi-secure-boot-keys",
    layer: "L0",
    parentSurfaceId: "L0-uefi-avb2-ab-boot",
    title: "UEFI Secure Boot product key hierarchy (PK-v1, KEK-v1, db-v1, db-v2)",
    otehonOracleRef: "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    oracleVectorFamily: null,
    mappedScorecardRows: ["A1", "G1", "G5"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L0.2-avb2-vbmeta-rollback",
    layer: "L0",
    parentSurfaceId: "L0-uefi-avb2-ab-boot",
    title: "AVB 2.0 vbmeta header integrity and monotonic anti-rollback enforcement",
    otehonOracleRef: "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    oracleVectorFamily: "avb2-vbmeta-rollback",
    mappedScorecardRows: ["G1", "H1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L0.3-ab-boot-control-slot-fallback",
    layer: "L0",
    parentSurfaceId: "L0-uefi-avb2-ab-boot",
    title: "14-partition A/B boot_control active slot selection and rollback fallback",
    otehonOracleRef: "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    oracleVectorFamily: "ab-boot-control-slot-fallback",
    mappedScorecardRows: ["H1", "H2", "H3"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L0.4-ram-live-initramfs-boot",
    layer: "L0",
    parentSurfaceId: "L0-uefi-avb2-ab-boot",
    title: "7735HS RAM-live UEFI boot, USB install guard, and recovery image isolation",
    otehonOracleRef: "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    oracleVectorFamily: null,
    mappedScorecardRows: ["A1", "A3", "A4", "A5", "H3"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L1: GKI x86_64/aarch64 syscall W^X (-EACCES) & capability gating (4 surfaces)
  {
    id: "L1.1-gki-x86_64-syscall-abi",
    layer: "L1",
    parentSurfaceId: "L1-gki-syscall-wx-caps",
    title: "GKI x86_64 syscall dispatch and unknown-syscall -ENOSYS refusal",
    otehonOracleRef: "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    oracleVectorFamily: "gki-syscall-wx-and-cap-gate",
    mappedScorecardRows: ["A1", "G2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L1.2-gki-aarch64-syscall-parity",
    layer: "L1",
    parentSurfaceId: "L1-gki-syscall-wx-caps",
    title: "Dual-ISA aarch64 syscall parity contract against x86_64 reference",
    otehonOracleRef: "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    oracleVectorFamily: "gki-syscall-wx-and-cap-gate",
    mappedScorecardRows: ["G2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L1.3-wx-mmap-mprotect-eacces",
    layer: "L1",
    parentSurfaceId: "L1-gki-syscall-wx-caps",
    title: "Strict W^X enforcement on mmap/mprotect returning -EACCES",
    otehonOracleRef: "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    oracleVectorFamily: "gki-syscall-wx-and-cap-gate",
    mappedScorecardRows: ["G2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L1.4-capability-gate-eperm",
    layer: "L1",
    parentSurfaceId: "L1-gki-syscall-wx-caps",
    title: "Privileged syscall capability gate returning -EPERM without grant",
    otehonOracleRef: "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    oracleVectorFamily: "gki-syscall-wx-and-cap-gate",
    mappedScorecardRows: ["G2", "G4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L2: NVMe 512e block layer, dm-verity, userdata encryption & Awai FS (4 surfaces)
  {
    id: "L2.1-nvme-512e-sector-geometry",
    layer: "L2",
    parentSurfaceId: "L2-nvme-512e-storage-fs",
    title: "NVMe 512e logical sector enforcement (512 B logical / 4096 B physical; 4Kn rejected)",
    otehonOracleRef: "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L2.2-gpt-14-partition-ab-table",
    layer: "L2",
    parentSurfaceId: "L2-nvme-512e-storage-fs",
    title: "Exact 14-partition A/B GPT geometry over 256,060,514,304 B NVMe disk",
    otehonOracleRef: "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F1", "A3", "H1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L2.3-dm-verity-super-ro",
    layer: "L2",
    parentSurfaceId: "L2-nvme-512e-storage-fs",
    title: "super dynamic partition layout and dm-verity read-only integrity",
    otehonOracleRef: "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F2", "G1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L2.4-userdata-fscrypt-awai-wnfs",
    layer: "L2",
    parentSurfaceId: "L2-nvme-512e-storage-fs",
    title: "userdata encryption at rest, USB storage mounting, and Awai FS (WNFS) durability",
    otehonOracleRef: "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F2", "F5", "G3", "H4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L3: UEFI GOP & Radeon 680M Yellow Carp RDNA2 KMS/Vulkan display stack (3 surfaces)
  {
    id: "L3.1-uefi-gop-preboot-framebuffer",
    layer: "L3",
    parentSurfaceId: "L3-radeon680m-drm-gop",
    title: "UEFI GOP pre-boot framebuffer handoff and early console output",
    otehonOracleRef: "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    oracleVectorFamily: null,
    mappedScorecardRows: ["A1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L3.2-yellow-carp-12-blobs-firmware",
    layer: "L3",
    parentSurfaceId: "L3-radeon680m-drm-gop",
    title: "AMD Radeon 680M Yellow Carp 12-blob amdgpu firmware loading verification",
    otehonOracleRef: "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    oracleVectorFamily: null,
    mappedScorecardRows: ["A1", "A2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L3.3-rdna2-kms-drm-vulkan-output",
    layer: "L3",
    parentSurfaceId: "L3-radeon680m-drm-gop",
    title: "RDNA2 KMS/DRM display modesetting, hotplug survival, external display scaling, and audio",
    otehonOracleRef: "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    oracleVectorFamily: null,
    mappedScorecardRows: ["A2", "I3", "I4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L4: Ethernet (r8169 / e1000e / igc), DHCP & Green-Cross egress-off policy (3 surfaces)
  {
    id: "L4.1-realtek-r8169-physical-nic",
    layer: "L4",
    parentSurfaceId: "L4-nic-r8169-e1000e-netd",
    title: "Realtek r8169 primary physical GbE driver bring-up and DHCP lease",
    otehonOracleRef: "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F4", "C9"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L4.2-intel-e1000e-igc-nic",
    layer: "L4",
    parentSurfaceId: "L4-nic-r8169-e1000e-netd",
    title: "Intel e1000e (QEMU mimic and PCIe) and igc NIC driver parity + Wi-Fi/BT inventory",
    otehonOracleRef: "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    oracleVectorFamily: null,
    mappedScorecardRows: ["F3", "F4", "F6"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L4.3-green-cross-default-egress-off",
    layer: "L4",
    parentSurfaceId: "L4-nic-r8169-e1000e-netd",
    title: "Connectivity netd and Green-Cross ADR-2608130100 fail-closed default-egress-off gate",
    otehonOracleRef: "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    oracleVectorFamily: null,
    mappedScorecardRows: ["E2", "G4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L5: Binder IPC Parcel framing, SELinux -> kotoba.grant default-deny & Credential Cards (4 surfaces)
  {
    id: "L5.1-binder-parcel-ipc-framing",
    layer: "L5",
    parentSurfaceId: "L5-binder-selinux-grant",
    title: "Binder IPC Parcel header framing and transaction boundary verification",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    oracleVectorFamily: "binder-selinux-grant-and-credential-cards",
    mappedScorecardRows: ["G2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L5.2-selinux-enforcing-baseline",
    layer: "L5",
    parentSurfaceId: "L5-binder-selinux-grant",
    title: "SELinux Enforcing context intersection mapped to kotoba.grant capability policy",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    oracleVectorFamily: "binder-selinux-grant-and-credential-cards",
    mappedScorecardRows: ["G2", "G4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L5.3-kotoba-grant-default-deny",
    layer: "L5",
    parentSurfaceId: "L5-binder-selinux-grant",
    title: "kotoba.grant default-deny permission broker (data-not-authority)",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    oracleVectorFamily: "binder-selinux-grant-and-credential-cards",
    mappedScorecardRows: ["G4", "D7"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L5.4-credential-cards-keystore",
    layer: "L5",
    parentSurfaceId: "L5-binder-selinux-grant",
    title: "ADR-0093 Credential Cards keystore-bound signing, passkey auth, and raw-key export refusal",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    oracleVectorFamily: "binder-selinux-grant-and-credential-cards",
    mappedScorecardRows: ["B1", "B2", "B3", "G5"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L6: APK Signing Block v2 framing & DEX (035/039/041) verification (3 surfaces)
  {
    id: "L6.1-apk-sig-block-v2-framing",
    layer: "L6",
    parentSurfaceId: "L6-apk-v2-dex-art-compat",
    title: "APK Signing Block v2 framing, magic validation, and digest tamper refusal",
    otehonOracleRef: "network-awai/awai-os@913c6baa:art/libdexfile",
    oracleVectorFamily: "apk-signing-block-v2-framing",
    mappedScorecardRows: ["G1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L6.2-dex-035-039-041-adler32",
    layer: "L6",
    parentSurfaceId: "L6-apk-v2-dex-art-compat",
    title: "DEX 035/039/041 header, file_size, and Adler-32 integrity verification",
    otehonOracleRef: "network-awai/awai-os@913c6baa:art/libdexfile",
    oracleVectorFamily: "dex-header-and-adler32",
    mappedScorecardRows: ["G1", "G2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L6.3-art-kotoba-isolation-boundary",
    layer: "L6",
    parentSurfaceId: "L6-apk-v2-dex-art-compat",
    title: "Kotoba/Amu selfhost-only isolation boundary with zero Otehon runtime fallback (AWAI-160)",
    otehonOracleRef: "network-awai/awai-os@913c6baa:art/libdexfile",
    oracleVectorFamily: null,
    mappedScorecardRows: ["G2", "E7"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L7: SurfaceFlinger / Wayland-HWC compositor & input pipeline (3 surfaces)
  {
    id: "L7.1-surfaceflinger-wayland-hwc",
    layer: "L7",
    parentSurfaceId: "L7-surfaceflinger-wayland-hwc",
    title: "SurfaceFlinger / Wayland-HWC compositor surface management and window controls",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    oracleVectorFamily: null,
    mappedScorecardRows: ["C2", "C3", "C4", "C5", "C10"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L7.2-input-kbd-pointer-ime-jp",
    layer: "L7",
    parentSurfaceId: "L7-surfaceflinger-wayland-hwc",
    title: "Keyboard, pointer/wheel, touchpad gestures, text editing, and Japanese IME input",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    oracleVectorFamily: null,
    mappedScorecardRows: ["D1", "D2", "D3", "D4", "D5", "D6"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L7.3-clipboard-dnd-a11y-scaling",
    layer: "L7",
    parentSurfaceId: "L7-surfaceflinger-wayland-hwc",
    title: "Permissioned clipboard, drag-and-drop, high-contrast, screen reader, low-vision scaling, keyboard-only nav",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    oracleVectorFamily: null,
    mappedScorecardRows: ["D7", "D8", "I5", "I6", "I7", "I8"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L8: SystemServer (AMS/WMS/PMS/IMS/Power/Connectivity) & LineageOS 24 extensions (4 surfaces)
  {
    id: "L8.1-ams-wms-window-lifecycle",
    layer: "L8",
    parentSurfaceId: "L8-systemserver-lineage24",
    title: "ActivityManagerService and WindowManagerService process/window lifecycle parity",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    oracleVectorFamily: null,
    mappedScorecardRows: ["C1", "C2", "C3", "C4", "C5", "C7"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L8.2-pms-ims-power-connectivity",
    layer: "L8",
    parentSurfaceId: "L8-systemserver-lineage24",
    title: "PackageManager, InputManager, PowerManager (suspend/resume, battery), and ConnectivityService",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    oracleVectorFamily: null,
    mappedScorecardRows: ["C8", "C9", "I1", "I2"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L8.3-lineage-sdk-trust-privacy",
    layer: "L8",
    parentSurfaceId: "L8-systemserver-lineage24",
    title: "LineageOS 24 lineage-sdk and Trust / Privacy Guard differential semantics",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    oracleVectorFamily: null,
    mappedScorecardRows: ["G4", "C7", "C8"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L8.4-seedvault-lineage-updater",
    layer: "L8",
    parentSurfaceId: "L8-systemserver-lineage24",
    title: "LineageOS 24 Seedvault backup/restore and A/B signed Updater differential contract",
    otehonOracleRef: "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    oracleVectorFamily: null,
    mappedScorecardRows: ["H1", "H2", "H4"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },

  // L9: Awai Home, Itonami Store, Manimani Bots, Green-Cross & Credential Cards (4 surfaces)
  {
    id: "L9.1-awai-home-meiji-shell",
    layer: "L9",
    parentSurfaceId: "L9-awai-meiji-manimani",
    title: "Awai Home (network.awai.home) Meiji launcher, dock, notifications, and settings shell",
    otehonOracleRef: "network-awai/awai-os@913c6baa:apps/meiji",
    oracleVectorFamily: null,
    mappedScorecardRows: ["C1", "C7", "C8", "C9", "C10"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L9.2-itonami-store-signed-cid",
    layer: "L9",
    parentSurfaceId: "L9-awai-meiji-manimani",
    title: "Itonami Store (network.awai.store) signed content-addressed application admission",
    otehonOracleRef: "network-awai/awai-os@913c6baa:apps/meiji",
    oracleVectorFamily: null,
    mappedScorecardRows: ["G1", "E7"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L9.3-manimani-bots-workspace",
    layer: "L9",
    parentSurfaceId: "L9-awai-meiji-manimani",
    title: "Manimani Bots (network.itonami.app) primary Awai VM front-door workspace and receipts",
    otehonOracleRef: "network-awai/awai-os@913c6baa:apps/meiji",
    oracleVectorFamily: null,
    mappedScorecardRows: ["E7", "C1", "B1"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
  {
    id: "L9.4-browser-cssom-dapp-launch",
    layer: "L9",
    parentSurfaceId: "L9-awai-meiji-manimani",
    title: "Shared Browser/CSSOM HTTPS, JavaScript, tabs, file picker, media playback, and dapp launch",
    otehonOracleRef: "network-awai/awai-os@913c6baa:apps/meiji",
    oracleVectorFamily: null,
    mappedScorecardRows: ["E1", "E2", "E3", "E4", "E5", "E6", "E7"],
    status: "unverified",
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
  },
];

export interface ManifestGptPartitionEntry {
  number: number;
  name: string;
  firstLba: number;
  sectors: number;
  lastLba: number;
  sizeBytes: number;
  guid: string;
  typeGuid: string;
}

export interface P5RamLiveManifestPayload {
  schema: "aiueos.7735hs-p5-ram-live-manifest.v1";
  cidType: ":cid/p5-7735hs-ram-live-manifest";
  handanTocScope: "codex:KOTOBA-1045";
  linearRefs: string[];
  distributionId: string;
  hardwareId: string;
  deviceId: string;
  sourceBindings: {
    profilePath: string;
    profileSha256: string;
    hardwarePath: string;
    hardwareSha256: string;
  };
  invariants: {
    selfhostLanguage: "kotoba";
    selfhostCompiler: "amu";
    selfhostOnly: true;
    noAospRuntimeFallback: true;
    runtimeFallbackToLineageOs: false;
    noOtehonInReleaseRoute: true;
    noLinuxVmPremise: true;
    vmKind: "awai-vm-android";
    unverifiedEqualsUnachieved: true;
    qemuNeverCountsAsPhysical: true;
    cuttlefishNeverCountsAsPhysical: true;
    requireThirdPartyReadbackForPhysicalP5: true;
    require512eLogicalSectors: true;
  };
  physicalGate: {
    requiresOwnerPhysicalGate: true;
    physicalAcceptanceStatus: "unverified";
    physicalScorePct: 0;
    physicalAcceptanceClaimed: false;
    thirdPartyReadbackRequired: true;
    verifiedPhysicalReadbackPresent: false;
  };
  uefiSecureBootPolicy: {
    firmwareType: "UEFI";
    required: true;
    keyHierarchy: string[];
    keyClass: string;
    certNamingPrefix: string;
    preBootDisplay: string;
    runtimeDisplay: string;
  };
  gpuFirmwareInventory: {
    vendor: string;
    modelName: string;
    codename: string;
    architecture: string;
    computeUnits: number;
    driver: string;
    linuxFirmwareRelease: string;
    linuxFirmwareRevision: string;
    yellowCarpBlobCount: number;
    yellowCarpBlobs: Array<{ path: string; subsystem: string }>;
  };
  nicInventory: {
    ethernetDrivers: string[];
    primaryPhysicalNic: {
      vendor: string;
      driver: string;
      firmwareFamily: string;
    };
    supportedIntelNics: string[];
    qemuMimicNic: string;
  };
  storageGptGeometry: {
    interface: string;
    capacityGb: number;
    diskBytes: number;
    sectorFormat: "512e";
    logicalSectorBytes: 512;
    physicalSectorBytes: 4096;
    totalLogicalSectors: number;
    reject4Kn: true;
    scheme: string;
    diskGuid: string;
    partitionCount: number;
    partitions: ManifestGptPartitionEntry[];
  };
  scorecardV1: {
    schema: string;
    linearRef: string;
    verificationCharter: string;
    rowCount: number;
    weightSum: number;
    requiresOwnerPhysicalGate: true;
    physicalScorePct: 0;
    rows: ScorecardCanonicalRow[];
  };
  lineage24DifferentialSurfaces: {
    repository: string;
    lineageosVersion: string;
    androidVersion: string;
    manifestCommit: string;
    projectCount: number;
    vmKind: "awai-vm-android";
    layerCount: number;
    totalLayerWeightBp: number;
    surfaceCount: number;
    requiresOwnerPhysicalGate: true;
    physicalScorePct: 0;
    layers: CuttlefishSurfaceSpec[];
    surfaces: Lineage24DifferentialSurface[];
  };
}

export interface P5RamLiveManifestOutput {
  manifestCid: string;
  manifestCidType: ":cid/p5-7735hs-ram-live-manifest";
  dagCborSha256: string;
  dagCborByteLength: number;
  requiresOwnerPhysicalGate: true;
  physicalScorePct: 0;
  physicalAcceptanceClaimed: false;
  payload: P5RamLiveManifestPayload;
}

export interface BuildManifestOptions {
  repoRoot?: string;
  expectedProfileSha256?: string;
  expectedHardwareSha256?: string;
  profileOverride?: DistributionProfileSpec;
  hardwareOverride?: Hardware7735hsSpec;
  surfacesOverride?: Lineage24DifferentialSurface[];
  requestedPhysicalScorePct?: number;
  requiresOwnerPhysicalGate?: boolean;
  verifiedPhysicalReadbackPresent?: boolean;
}

export interface ParsedManifestCliArgs {
  dryRun: boolean;
  outPath: string | null;
  verifyPath: string | null;
  expectedProfileSha256: string | null;
  expectedHardwareSha256: string | null;
}

function isRetiredLinuxVmValue(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  const lower = raw.trim().toLowerCase();
  return (
    RETIRED_LINUX_VM_TOKENS.some((t) => lower === t || lower.includes(t)) ||
    lower.includes("linux")
  );
}

function sha256Utf8(raw: string): string {
  return createHash("sha256").update(raw, "utf8").digest("hex");
}

function validateHexSha256(value: string, label: string): string {
  const normalized = value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new ManifestBuilderError(
      "ERR_SOURCE_HASH_TAMPER",
      `${label} must be a 64-character lowercase hex SHA-256 digest; got ${JSON.stringify(value)}.`,
    );
  }
  return normalized;
}

function validateUefiSecureBoot(hardware: Hardware7735hsSpec): void {
  const fw = hardware.firmware;
  if (!fw || fw.type !== "UEFI" || !fw.secureBoot || fw.secureBoot.required !== true) {
    throw new ManifestBuilderError(
      "ERR_SECURE_BOOT_KEY_MISMATCH",
      "hardware-7735hs.json must require UEFI Secure Boot (firmware.type='UEFI', secureBoot.required=true).",
    );
  }
  const keys = fw.secureBoot.keyHierarchy;
  if (
    !Array.isArray(keys) ||
    keys.length !== EXPECTED_SECURE_BOOT_KEYS.length ||
    EXPECTED_SECURE_BOOT_KEYS.some((k, idx) => keys[idx] !== k)
  ) {
    throw new ManifestBuilderError(
      "ERR_SECURE_BOOT_KEY_MISMATCH",
      `UEFI Secure Boot key hierarchy must match exact chain [${EXPECTED_SECURE_BOOT_KEYS.join(", ")}]; got [${Array.isArray(keys) ? keys.join(", ") : "invalid"}].`,
    );
  }
}

function validateYellowCarpFirmware(hardware: Hardware7735hsSpec): Array<{ path: string; subsystem: string }> {
  const gpu = hardware.gpu;
  if (!gpu || gpu.driver !== "amdgpu" || !Array.isArray(gpu.yellowCarpFirmwareBlobs)) {
    throw new ManifestBuilderError(
      "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
      "hardware-7735hs.json must declare amdgpu Radeon 680M Yellow Carp firmware blobs.",
    );
  }
  if (
    gpu.yellowCarpFirmwareBlobCount !== EXPECTED_YELLOW_CARP_BLOBS.length ||
    gpu.yellowCarpFirmwareBlobs.length !== EXPECTED_YELLOW_CARP_BLOBS.length
  ) {
    throw new ManifestBuilderError(
      "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
      `Expected exactly ${EXPECTED_YELLOW_CARP_BLOBS.length} AMDGPU Yellow Carp firmware blobs; got count=${String(gpu.yellowCarpFirmwareBlobCount)}, entries=${gpu.yellowCarpFirmwareBlobs.length}.`,
    );
  }
  const seen = new Set<string>();
  for (const blob of gpu.yellowCarpFirmwareBlobs) {
    if (typeof blob.path !== "string" || seen.has(blob.path)) {
      throw new ManifestBuilderError(
        "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
        `Duplicate or invalid Yellow Carp firmware blob entry: ${String(blob.path)}.`,
      );
    }
    seen.add(blob.path);
  }
  const missing = EXPECTED_YELLOW_CARP_BLOBS.filter((p) => !seen.has(p));
  const extra = [...seen].filter(
    (p) => !(EXPECTED_YELLOW_CARP_BLOBS as readonly string[]).includes(p),
  );
  if (missing.length > 0 || extra.length > 0) {
    throw new ManifestBuilderError(
      "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
      `AMDGPU Yellow Carp firmware mismatch: missing=[${missing.join(", ")}], unexpected=[${extra.join(", ")}].`,
    );
  }
  return [...gpu.yellowCarpFirmwareBlobs]
    .map((b) => ({ path: b.path, subsystem: b.subsystem }))
    .sort((a, b) => a.path.localeCompare(b.path));
}

function validateNicInventory(hardware: Hardware7735hsSpec): void {
  const net = hardware.network;
  if (!net || !Array.isArray(net.ethernetDrivers)) {
    throw new ManifestBuilderError(
      "ERR_NIC_INVENTORY_MISMATCH",
      "hardware-7735hs.json missing network.ethernetDrivers inventory.",
    );
  }
  const drivers = new Set(net.ethernetDrivers);
  const missing = EXPECTED_NIC_DRIVERS.filter((d) => !drivers.has(d));
  if (missing.length > 0) {
    throw new ManifestBuilderError(
      "ERR_NIC_INVENTORY_MISMATCH",
      `NIC inventory missing required drivers: ${missing.join(", ")}.`,
    );
  }
  if (net.primaryPhysicalNic?.driver !== "r8169") {
    throw new ManifestBuilderError(
      "ERR_NIC_INVENTORY_MISMATCH",
      `Primary physical NIC driver must be 'r8169'; got ${String(net.primaryPhysicalNic?.driver)}.`,
    );
  }
  if (net.qemuMimicNic !== "e1000e") {
    throw new ManifestBuilderError(
      "ERR_NIC_INVENTORY_MISMATCH",
      `QEMU mimic NIC driver must be 'e1000e'; got ${String(net.qemuMimicNic)}.`,
    );
  }
  const intel = new Set(net.supportedIntelNics ?? []);
  if (!intel.has("e1000e") || !intel.has("igc")) {
    throw new ManifestBuilderError(
      "ERR_NIC_INVENTORY_MISMATCH",
      "NIC inventory supportedIntelNics must include both 'e1000e' and 'igc'.",
    );
  }
}

function validate512eGptGeometry(hardware: Hardware7735hsSpec): ManifestGptPartitionEntry[] {
  const storage = hardware.storage;
  if (!storage) {
    throw new ManifestBuilderError(
      "ERR_SECTOR_SIZE_NOT_512E",
      "hardware-7735hs.json missing storage specification.",
    );
  }
  if (
    storage.logicalSectorBytes !== EXPECTED_LOGICAL_SECTOR_BYTES ||
    storage.sectorFormat !== "512e" ||
    storage.reject4Kn !== true
  ) {
    throw new ManifestBuilderError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `7735HS NVMe geometry must strictly enforce 512e (logicalSectorBytes=512, sectorFormat='512e', reject4Kn=true); got logicalSectorBytes=${String(storage.logicalSectorBytes)}, sectorFormat=${String(storage.sectorFormat)}, reject4Kn=${String(storage.reject4Kn)} (4Kn rejected fail-closed).`,
    );
  }
  if (storage.physicalSectorBytes !== EXPECTED_PHYSICAL_SECTOR_BYTES) {
    throw new ManifestBuilderError(
      "ERR_SECTOR_SIZE_NOT_512E",
      `7735HS NVMe physicalSectorBytes must be 4096 for 512e; got ${String(storage.physicalSectorBytes)}.`,
    );
  }
  if (storage.diskBytes !== EXPECTED_DISK_BYTES) {
    throw new ManifestBuilderError(
      "ERR_DISK_SIZE_MISMATCH",
      `7735HS NVMe diskBytes must be exactly ${EXPECTED_DISK_BYTES}; got ${String(storage.diskBytes)}.`,
    );
  }

  const gpt = storage.gpt;
  if (
    !gpt ||
    gpt.partitionCount !== EXPECTED_GPT_PARTITION_COUNT ||
    !Array.isArray(gpt.partitions) ||
    gpt.partitions.length !== EXPECTED_GPT_PARTITION_COUNT
  ) {
    throw new ManifestBuilderError(
      "ERR_GPT_LAYOUT_MISMATCH",
      `7735HS GPT must define exactly ${EXPECTED_GPT_PARTITION_COUNT} A/B partitions; got count=${String(gpt?.partitionCount)}, entries=${Array.isArray(gpt?.partitions) ? gpt.partitions.length : "invalid"}.`,
    );
  }

  const seenNames = new Set<string>();
  let prevLastLba = 0;
  const entries: ManifestGptPartitionEntry[] = [];

  for (let i = 0; i < gpt.partitions.length; i++) {
    const p: GptPartitionSpec = gpt.partitions[i];
    if (p.number !== i + 1) {
      throw new ManifestBuilderError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `GPT partition index ${i} must have number ${i + 1}; got ${String(p.number)}.`,
      );
    }
    if (typeof p.name !== "string" || p.name.trim().length === 0 || seenNames.has(p.name)) {
      throw new ManifestBuilderError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `Invalid or duplicate GPT partition name at #${p.number}: ${String(p.name)}.`,
      );
    }
    seenNames.add(p.name);

    if (
      !Number.isInteger(p.firstLba) ||
      p.firstLba < 2048 ||
      !Number.isInteger(p.sectors) ||
      p.sectors <= 0
    ) {
      throw new ManifestBuilderError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `Invalid LBA/sector bounds on partition #${p.number} (${p.name}): firstLba=${String(p.firstLba)}, sectors=${String(p.sectors)}.`,
      );
    }
    if (p.firstLba <= prevLastLba) {
      throw new ManifestBuilderError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `Overlapping or out-of-order GPT partition #${p.number} (${p.name}): firstLba=${p.firstLba} <= prevLastLba=${prevLastLba}.`,
      );
    }
    const lastLba = p.firstLba + p.sectors - 1;
    if (lastLba >= EXPECTED_TOTAL_LOGICAL_SECTORS - 33) {
      throw new ManifestBuilderError(
        "ERR_GPT_LAYOUT_MISMATCH",
        `GPT partition #${p.number} (${p.name}) lastLba=${lastLba} exceeds usable 512e disk bounds (${EXPECTED_TOTAL_LOGICAL_SECTORS - 34}).`,
      );
    }
    prevLastLba = lastLba;

    entries.push({
      number: p.number,
      name: p.name,
      firstLba: p.firstLba,
      sectors: p.sectors,
      lastLba,
      sizeBytes: p.sectors * EXPECTED_LOGICAL_SECTOR_BYTES,
      guid: p.guid.trim().toUpperCase(),
      typeGuid: p.typeGuid.trim().toUpperCase(),
    });
  }

  return entries;
}

function validateScorecardV1(profile: DistributionProfileSpec): {
  rows: ScorecardCanonicalRow[];
  weightSum: number;
  rowIds: Set<string>;
} {
  const sc = profile.scorecardV1;
  if (!sc || !Array.isArray(sc.rows)) {
    throw new ManifestBuilderError(
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      "profile.json missing scorecardV1.rows array.",
    );
  }
  const weightSum = sc.rows.reduce((sum, r) => sum + (typeof r.weight === "number" ? r.weight : 0), 0);
  if (weightSum !== EXPECTED_SCORECARD_WEIGHT_SUM) {
    throw new ManifestBuilderError(
      "ERR_SCORECARD_WEIGHT_SUM",
      `ChromeOS-grade KOTOBA-1036 scorecard row weights must sum strictly to ${EXPECTED_SCORECARD_WEIGHT_SUM}; got ${weightSum}.`,
    );
  }
  if (sc.rows.length !== EXPECTED_SCORECARD_ROW_COUNT) {
    throw new ManifestBuilderError(
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      `ChromeOS-grade KOTOBA-1036 scorecard must define exactly ${EXPECTED_SCORECARD_ROW_COUNT} rows; got ${sc.rows.length}.`,
    );
  }
  const rowIds = new Set<string>();
  for (const row of sc.rows) {
    if (typeof row.id !== "string" || row.id.trim().length === 0 || rowIds.has(row.id)) {
      throw new ManifestBuilderError(
        "ERR_SCORECARD_ROWS_INCOMPLETE",
        `Invalid or duplicate scorecard row id: ${String(row.id)}.`,
      );
    }
    if (!Number.isInteger(row.weight) || row.weight <= 0) {
      throw new ManifestBuilderError(
        "ERR_SCORECARD_WEIGHT_SUM",
        `Scorecard row ${row.id} weight must be a positive integer; got ${String(row.weight)}.`,
      );
    }
    rowIds.add(row.id);
  }
  return { rows: sc.rows.map((r) => ({ ...r })), weightSum, rowIds };
}

function validateLineage24Surfaces(
  profile: DistributionProfileSpec,
  surfaces: readonly Lineage24DifferentialSurface[],
  validRowIds: ReadonlySet<string>,
): { layers: CuttlefishSurfaceSpec[]; totalLayerWeightBp: number; surfaces: Lineage24DifferentialSurface[] } {
  const layers = profile.cuttlefishCompatSurfaces;
  if (!Array.isArray(layers) || layers.length !== EXPECTED_CUTTLEFISH_LAYER_COUNT) {
    throw new ManifestBuilderError(
      "ERR_SURFACE_COUNT_MISMATCH",
      `Expected ${EXPECTED_CUTTLEFISH_LAYER_COUNT} Cuttlefish compatibility layers; got ${Array.isArray(layers) ? layers.length : "invalid"}.`,
    );
  }
  const totalLayerWeightBp = layers.reduce((sum, l) => sum + l.weightBp, 0);
  if (totalLayerWeightBp !== EXPECTED_CUTTLEFISH_LAYER_WEIGHT_BP) {
    throw new ManifestBuilderError(
      "ERR_SURFACE_COUNT_MISMATCH",
      `Cuttlefish compatibility layer weights must sum to ${EXPECTED_CUTTLEFISH_LAYER_WEIGHT_BP} bp; got ${totalLayerWeightBp}.`,
    );
  }

  if (!Array.isArray(surfaces) || surfaces.length !== EXPECTED_LINEAGE24_SURFACE_COUNT) {
    throw new ManifestBuilderError(
      "ERR_SURFACE_COUNT_MISMATCH",
      `LineageOS 24 differential verification catalog must define exactly ${EXPECTED_LINEAGE24_SURFACE_COUNT} surfaces; got ${Array.isArray(surfaces) ? surfaces.length : "invalid"}.`,
    );
  }

  const layerById = new Map(layers.map((l) => [l.surfaceId, l]));
  const coveredLayers = new Set<string>();
  const seenSurfaceIds = new Set<string>();

  for (const s of surfaces) {
    if (typeof s.id !== "string" || s.id.trim().length === 0 || seenSurfaceIds.has(s.id)) {
      throw new ManifestBuilderError(
        "ERR_SURFACE_COUNT_MISMATCH",
        `Duplicate or invalid LineageOS 24 verification surface id: ${String(s.id)}.`,
      );
    }
    seenSurfaceIds.add(s.id);

    const parent = layerById.get(s.parentSurfaceId);
    if (!parent || parent.layer !== s.layer) {
      throw new ManifestBuilderError(
        "ERR_SURFACE_COUNT_MISMATCH",
        `Surface ${s.id} references unknown or mismatched layer/parentSurfaceId (${String(s.layer)} / ${String(s.parentSurfaceId)}).`,
      );
    }
    coveredLayers.add(parent.surfaceId);

    if (s.requiresOwnerPhysicalGate !== true) {
      throw new ManifestBuilderError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Surface ${s.id} must enforce requiresOwnerPhysicalGate=true fail-closed.`,
      );
    }
    if (s.physicalScorePct !== 0) {
      throw new ManifestBuilderError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        `Surface ${s.id} physicalScorePct must be 0 without verified physical 7735HS readback (KOTOBA-296); got ${String(s.physicalScorePct)}.`,
      );
    }
    for (const rowId of s.mappedScorecardRows) {
      if (!validRowIds.has(rowId)) {
        throw new ManifestBuilderError(
          "ERR_SURFACE_COUNT_MISMATCH",
          `Surface ${s.id} references unknown scorecard row id ${rowId}.`,
        );
      }
    }
  }

  if (coveredLayers.size !== EXPECTED_CUTTLEFISH_LAYER_COUNT) {
    throw new ManifestBuilderError(
      "ERR_SURFACE_COUNT_MISMATCH",
      `LineageOS 24 differential surfaces must cover all ${EXPECTED_CUTTLEFISH_LAYER_COUNT} layers (L0-L9); covered ${coveredLayers.size}.`,
    );
  }

  return {
    layers: layers.map((l) => ({ ...l })),
    totalLayerWeightBp,
    surfaces: surfaces.map((s) => ({
      ...s,
      mappedScorecardRows: [...s.mappedScorecardRows],
    })),
  };
}

function validateInvariantsAndPhysicalGate(
  profile: DistributionProfileSpec,
  options: BuildManifestOptions,
): void {
  const inv = profile.invariants;
  if (!inv || inv.noAospRuntimeFallback !== true || inv.runtimeFallbackToLineageOs === true) {
    throw new ManifestBuilderError(
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "profile.json must enforce noAospRuntimeFallback=true and runtimeFallbackToLineageOs=false (AGENTS.md / ADR-0026 D18).",
    );
  }
  if (
    inv.noLinuxVmPremise !== true ||
    profile.otehonOracle?.oracleVm?.vmKind !== "awai-vm-android" ||
    isRetiredLinuxVmValue(profile.otehonOracle?.oracleVm?.vmKind)
  ) {
    throw new ManifestBuilderError(
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "Only Android OS VM (awai-vm-android) is permitted; retired Linux guest VM premises are forbidden (ADR-0011).",
    );
  }

  const requiresGate = options.requiresOwnerPhysicalGate ?? true;
  if (requiresGate !== true) {
    throw new ManifestBuilderError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "7735HS P5 RAM-live manifest requires requiresOwnerPhysicalGate=true fail-closed.",
    );
  }

  const requestedScore = options.requestedPhysicalScorePct ?? profile.physicalReferenceMachine.physicalScorePct;
  const hasVerifiedReadback = options.verifiedPhysicalReadbackPresent === true;
  if (requestedScore !== 0 || hasVerifiedReadback) {
    throw new ManifestBuilderError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `Cannot set physicalScorePct=${String(requestedScore)} in RAM-live bundle manifest without verified physical 7735HS hardware + third-party readback (KOTOBA-296 / KOTOBA-1036).`,
    );
  }
  if (profile.physicalReferenceMachine.physicalScorePct !== 0) {
    throw new ManifestBuilderError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      `profile.json physicalReferenceMachine.physicalScorePct must remain 0 until verified physical 7735HS readback exists; got ${String(profile.physicalReferenceMachine.physicalScorePct)}.`,
    );
  }
}

export function build7735hsP5Manifest(options: BuildManifestOptions = {}): P5RamLiveManifestOutput {
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const profileRel = "distributions/7735hs-lineageos24/profile.json";
  const hardwareRel = "distributions/7735hs-lineageos24/hardware-7735hs.json";
  const profileAbs = resolve(repoRoot, profileRel);
  const hardwareAbs = resolve(repoRoot, hardwareRel);

  const profileRaw = readFileSync(profileAbs, "utf8");
  const hardwareRaw = readFileSync(hardwareAbs, "utf8");

  const profileSha256 = sha256Utf8(profileRaw);
  const hardwareSha256 = sha256Utf8(hardwareRaw);

  if (options.expectedProfileSha256 !== undefined) {
    const exp = validateHexSha256(options.expectedProfileSha256, "expectedProfileSha256");
    if (profileSha256 !== exp) {
      throw new ManifestBuilderError(
        "ERR_SOURCE_HASH_TAMPER",
        `profile.json SHA-256 tamper detected: expected ${exp}, observed ${profileSha256}.`,
      );
    }
  }
  if (options.expectedHardwareSha256 !== undefined) {
    const exp = validateHexSha256(options.expectedHardwareSha256, "expectedHardwareSha256");
    if (hardwareSha256 !== exp) {
      throw new ManifestBuilderError(
        "ERR_SOURCE_HASH_TAMPER",
        `hardware-7735hs.json SHA-256 tamper detected: expected ${exp}, observed ${hardwareSha256}.`,
      );
    }
  }

  const profile: DistributionProfileSpec =
    options.profileOverride ?? (JSON.parse(profileRaw) as DistributionProfileSpec);
  const hardware: Hardware7735hsSpec =
    options.hardwareOverride ?? (JSON.parse(hardwareRaw) as Hardware7735hsSpec);

  validateInvariantsAndPhysicalGate(profile, options);
  validateUefiSecureBoot(hardware);
  const yellowCarpBlobs = validateYellowCarpFirmware(hardware);
  validateNicInventory(hardware);
  const gptPartitions = validate512eGptGeometry(hardware);
  const { rows: scorecardRows, weightSum, rowIds } = validateScorecardV1(profile);
  const lineageSurfaces = validateLineage24Surfaces(
    profile,
    options.surfacesOverride ?? CANONICAL_LINEAGE24_VERIFICATION_SURFACES,
    rowIds,
  );

  const payload: P5RamLiveManifestPayload = {
    schema: "aiueos.7735hs-p5-ram-live-manifest.v1",
    cidType: ":cid/p5-7735hs-ram-live-manifest",
    handanTocScope: "codex:KOTOBA-1045",
    linearRefs: ["KOTOBA-1045", "KOTOBA-1036", "KOTOBA-1051", "KOTOBA-1052", "KOTOBA-296"],
    distributionId: profile.id,
    hardwareId: hardware.id,
    deviceId: hardware.deviceId,
    sourceBindings: {
      profilePath: profileRel,
      profileSha256,
      hardwarePath: hardwareRel,
      hardwareSha256,
    },
    invariants: {
      selfhostLanguage: "kotoba",
      selfhostCompiler: "amu",
      selfhostOnly: true,
      noAospRuntimeFallback: true,
      runtimeFallbackToLineageOs: false,
      noOtehonInReleaseRoute: true,
      noLinuxVmPremise: true,
      vmKind: "awai-vm-android",
      unverifiedEqualsUnachieved: true,
      qemuNeverCountsAsPhysical: true,
      cuttlefishNeverCountsAsPhysical: true,
      requireThirdPartyReadbackForPhysicalP5: true,
      require512eLogicalSectors: true,
    },
    physicalGate: {
      requiresOwnerPhysicalGate: true,
      physicalAcceptanceStatus: "unverified",
      physicalScorePct: 0,
      physicalAcceptanceClaimed: false,
      thirdPartyReadbackRequired: true,
      verifiedPhysicalReadbackPresent: false,
    },
    uefiSecureBootPolicy: {
      firmwareType: "UEFI",
      required: true,
      keyHierarchy: [...EXPECTED_SECURE_BOOT_KEYS],
      keyClass: hardware.firmware.secureBoot.keyClass,
      certNamingPrefix: hardware.firmware.secureBoot.certNamingPrefix,
      preBootDisplay: hardware.firmware.display.preBoot,
      runtimeDisplay: hardware.firmware.display.runtime,
    },
    gpuFirmwareInventory: {
      vendor: hardware.gpu.vendor,
      modelName: hardware.gpu.modelName,
      codename: hardware.gpu.codename,
      architecture: hardware.gpu.architecture,
      computeUnits: hardware.gpu.computeUnits,
      driver: hardware.gpu.driver,
      linuxFirmwareRelease: hardware.gpu.linuxFirmwareRelease,
      linuxFirmwareRevision: hardware.gpu.linuxFirmwareRevision,
      yellowCarpBlobCount: yellowCarpBlobs.length,
      yellowCarpBlobs,
    },
    nicInventory: {
      ethernetDrivers: [...hardware.network.ethernetDrivers],
      primaryPhysicalNic: { ...hardware.network.primaryPhysicalNic },
      supportedIntelNics: [...hardware.network.supportedIntelNics],
      qemuMimicNic: hardware.network.qemuMimicNic,
    },
    storageGptGeometry: {
      interface: hardware.storage.interface,
      capacityGb: hardware.storage.capacityGb,
      diskBytes: EXPECTED_DISK_BYTES,
      sectorFormat: "512e",
      logicalSectorBytes: 512,
      physicalSectorBytes: 4096,
      totalLogicalSectors: EXPECTED_TOTAL_LOGICAL_SECTORS,
      reject4Kn: true,
      scheme: hardware.storage.gpt.scheme,
      diskGuid: hardware.storage.gpt.diskGuid.trim().toUpperCase(),
      partitionCount: gptPartitions.length,
      partitions: gptPartitions,
    },
    scorecardV1: {
      schema: profile.scorecardV1.schema,
      linearRef: profile.scorecardV1.linearRef,
      verificationCharter: profile.scorecardV1.verificationCharter,
      rowCount: scorecardRows.length,
      weightSum,
      requiresOwnerPhysicalGate: true,
      physicalScorePct: 0,
      rows: scorecardRows,
    },
    lineage24DifferentialSurfaces: {
      repository: profile.otehonOracle.repository,
      lineageosVersion: profile.otehonOracle.lineageosVersion,
      androidVersion: profile.otehonOracle.androidVersion,
      manifestCommit: profile.otehonOracle.manifestCommit,
      projectCount: profile.otehonOracle.projectCount,
      vmKind: "awai-vm-android",
      layerCount: lineageSurfaces.layers.length,
      totalLayerWeightBp: lineageSurfaces.totalLayerWeightBp,
      surfaceCount: lineageSurfaces.surfaces.length,
      requiresOwnerPhysicalGate: true,
      physicalScorePct: 0,
      layers: lineageSurfaces.layers,
      surfaces: lineageSurfaces.surfaces,
    },
  };

  const { cid, sha256Hex, cborBytes } = computeDagCborCidV1(
    payload as unknown as DagCborValue,
  );

  return {
    manifestCid: cid,
    manifestCidType: ":cid/p5-7735hs-ram-live-manifest",
    dagCborSha256: sha256Hex,
    dagCborByteLength: cborBytes.length,
    requiresOwnerPhysicalGate: true,
    physicalScorePct: 0,
    physicalAcceptanceClaimed: false,
    payload,
  };
}

export function verify7735hsP5Manifest(
  manifest: P5RamLiveManifestOutput,
  options: { repoRoot?: string } = {},
): { verified: true; manifestCid: string; dagCborSha256: string } {
  if (!manifest || typeof manifest !== "object" || !manifest.payload) {
    throw new ManifestBuilderError(
      "ERR_MANIFEST_DIGEST_MISMATCH",
      "Manifest object is missing payload.",
    );
  }

  // 1. Fail-closed physical gate & anti-conflation assertions
  if (
    manifest.requiresOwnerPhysicalGate !== true ||
    manifest.physicalScorePct !== 0 ||
    manifest.physicalAcceptanceClaimed !== false ||
    manifest.payload.physicalGate?.requiresOwnerPhysicalGate !== true ||
    manifest.payload.physicalGate?.physicalScorePct !== 0 ||
    manifest.payload.physicalGate?.physicalAcceptanceClaimed !== false ||
    manifest.payload.scorecardV1?.physicalScorePct !== 0 ||
    manifest.payload.lineage24DifferentialSurfaces?.physicalScorePct !== 0
  ) {
    throw new ManifestBuilderError(
      "ERR_PHYSICAL_GATE_VIOLATION",
      "Manifest violates KOTOBA-296 physical gate: requiresOwnerPhysicalGate must be true and physicalScorePct must be 0.",
    );
  }

  // 2. Recompute DAG-CBOR CIDv1 to detect any post-seal payload tamper
  const recomputed = computeDagCborCidV1(manifest.payload as unknown as DagCborValue);
  if (
    recomputed.cid !== manifest.manifestCid ||
    recomputed.sha256Hex !== manifest.dagCborSha256 ||
    recomputed.cborBytes.length !== manifest.dagCborByteLength
  ) {
    throw new ManifestBuilderError(
      "ERR_MANIFEST_DIGEST_MISMATCH",
      `Manifest DAG-CBOR CIDv1 digest mismatch: expected (${manifest.manifestCid}, ${manifest.dagCborSha256}), recomputed (${recomputed.cid}, ${recomputed.sha256Hex}).`,
    );
  }

  // 3. Re-check source file SHA-256 bindings and all structural invariants on disk
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");
  const rebuilt = build7735hsP5Manifest({
    repoRoot,
    expectedProfileSha256: manifest.payload.sourceBindings.profileSha256,
    expectedHardwareSha256: manifest.payload.sourceBindings.hardwareSha256,
  });

  if (rebuilt.manifestCid !== manifest.manifestCid) {
    throw new ManifestBuilderError(
      "ERR_MANIFEST_DIGEST_MISMATCH",
      `Manifest CID does not match canonical rebuild from source files: manifest=${manifest.manifestCid}, canonical=${rebuilt.manifestCid}.`,
    );
  }

  return {
    verified: true,
    manifestCid: manifest.manifestCid,
    dagCborSha256: manifest.dagCborSha256,
  };
}

export function parseManifestCliArgs(argv: string[]): ParsedManifestCliArgs {
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--linux-vm" || token.startsWith("--linux-vm=")) {
      throw new ManifestBuilderError(
        "ERR_RETIRED_LINUX_VM_PREMISE",
        "Retired Linux guest VM premises (awai-vm-linux / Lima Linux) are forbidden per ADR-0011.",
      );
    }
    if (token === "--vm-kind" || token.startsWith("--vm-kind=")) {
      const val = token.includes("=") ? token.slice("--vm-kind=".length) : (argv[i + 1] ?? "");
      if (isRetiredLinuxVmValue(val)) {
        throw new ManifestBuilderError(
          "ERR_RETIRED_LINUX_VM_PREMISE",
          `Rejected --vm-kind=${val}: only awai-vm-android is permitted.`,
        );
      }
      if (val !== "awai-vm-android") {
        throw new ManifestBuilderError(
          "ERR_UNKNOWN_FLAG",
          `Unsupported --vm-kind=${val}; only awai-vm-android is permitted.`,
        );
      }
    }
    if (token === "--allow-otehon-fallback" || token.startsWith("--allow-otehon-fallback=")) {
      throw new ManifestBuilderError(
        "ERR_OTEHON_RUNTIME_FALLBACK",
        "Otehon (LineageOS 24) runtime fallback is strictly forbidden (AGENTS.md / ADR-0026 D18).",
      );
    }
    if (
      token === "--skip-owner-physical-gate" ||
      token.startsWith("--skip-owner-physical-gate=") ||
      token === "--count-qemu-as-physical" ||
      token.startsWith("--count-qemu-as-physical=")
    ) {
      throw new ManifestBuilderError(
        "ERR_PHYSICAL_GATE_VIOLATION",
        "KOTOBA-296 / KOTOBA-1036 strictly forbids bypassing requiresOwnerPhysicalGate or claiming physical score without physical readback.",
      );
    }
    if (token === "--physical-score-pct" || token.startsWith("--physical-score-pct=")) {
      const raw = token.includes("=")
        ? token.slice("--physical-score-pct=".length)
        : (argv[i + 1] ?? "");
      const num = Number(raw);
      if (!Number.isFinite(num) || num !== 0) {
        throw new ManifestBuilderError(
          "ERR_PHYSICAL_GATE_VIOLATION",
          `Refused --physical-score-pct=${raw}: physicalScorePct must remain 0 without verified physical 7735HS readback (KOTOBA-296).`,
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
        "dry-run": { type: "boolean", default: false },
        out: { type: "string" },
        verify: { type: "string" },
        "expected-profile-sha256": { type: "string" },
        "expected-hardware-sha256": { type: "string" },
        "vm-kind": { type: "string" },
        "physical-score-pct": { type: "string" },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ManifestBuilderError("ERR_UNKNOWN_FLAG", `Fail-closed CLI parse error: ${msg}`);
  }

  return {
    dryRun: Boolean(parsed.values["dry-run"]),
    outPath: typeof parsed.values.out === "string" ? parsed.values.out : null,
    verifyPath: typeof parsed.values.verify === "string" ? parsed.values.verify : null,
    expectedProfileSha256:
      typeof parsed.values["expected-profile-sha256"] === "string"
        ? parsed.values["expected-profile-sha256"]
        : null,
    expectedHardwareSha256:
      typeof parsed.values["expected-hardware-sha256"] === "string"
        ? parsed.values["expected-hardware-sha256"]
        : null,
  };
}

export function runBuildManifestCli(
  argv: string[],
  options: { repoRoot?: string } = {},
): P5RamLiveManifestOutput | { verified: true; manifestCid: string; dagCborSha256: string } {
  const cli = parseManifestCliArgs(argv);
  const repoRoot = options.repoRoot ?? resolve(dirname(import.meta.filename), "..");

  if (cli.verifyPath) {
    const raw = readFileSync(resolve(cli.verifyPath), "utf8");
    const manifest = JSON.parse(raw) as P5RamLiveManifestOutput;
    return verify7735hsP5Manifest(manifest, { repoRoot });
  }

  const manifest = build7735hsP5Manifest({
    repoRoot,
    expectedProfileSha256: cli.expectedProfileSha256 ?? undefined,
    expectedHardwareSha256: cli.expectedHardwareSha256 ?? undefined,
  });

  if (cli.outPath && !cli.dryRun) {
    const absOut = resolve(cli.outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  }

  return manifest;
}

const isDirectEntry =
  process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename);

if (isDirectEntry) {
  try {
    const result = runBuildManifestCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    if (err instanceof ManifestBuilderError) {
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
