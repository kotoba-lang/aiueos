// DO NOT EDIT BY HAND.
// Generated deterministically by tools/sonzai-aiueos-codegen.mts from canonical S-form ontologies:
//   - ontology/aiueos-7735hs-sonzai.kotoba (:cid/ontology = bafyreifmog2ymu2kfirhqyrdowztfql6tpktdq3rhhncmj7bihps2ouz5u)
//   - ontology/aiueos-aosp-compat-sonzai.kotoba (:cid/ontology = bafyreicm4w564umdu5nadsmtb3mphcccycdbgumw4fpk7yy2lcosneyndi)

export const SONZAI_CONTRACT_SCHEMA = "aiueos.sonzai-7735hs-contract.v1" as const;
export const OAC_SCHEMA_VERSION = "kotoba/oac/v1" as const;
export const SONZAI_SPEC_VERSION = "kotoba.sonzai/v1" as const;

export const SONZAI_ONTOLOGY_PROVENANCE = {
  "schemaVersion": "kotoba/oac/v1",
  "sonzaiVersion": "kotoba.sonzai/v1",
  "hardwareAndProfile": {
    "moduleName": "aiueos.7735hs.sonzai",
    "relPath": "ontology/aiueos-7735hs-sonzai.kotoba",
    "ontologyCid": "bafyreifmog2ymu2kfirhqyrdowztfql6tpktdq3rhhncmj7bihps2ouz5u",
    "dagCborSha256": "ac71b586534a2a2278622375b332c17e9bd531c37139da2627e141df2d3a99ed",
    "dagCborByteLength": 39284,
    "schemaVersion": "kotoba/oac/v1",
    "sonzaiVersion": "kotoba.sonzai/v1",
    "asOf": "2026-12-16",
    "issue": "KOTOBA-1045"
  },
  "aospCompat": {
    "moduleName": "aiueos.aosp.compat.sonzai",
    "relPath": "ontology/aiueos-aosp-compat-sonzai.kotoba",
    "ontologyCid": "bafyreicm4w564umdu5nadsmtb3mphcccycdbgumw4fpk7yy2lcosneyndi",
    "dagCborSha256": "4ce5bbee5183a75a01c9930ed8f38842c086135196e15eafe31a589d26930d1a",
    "dagCborByteLength": 70239,
    "schemaVersion": "kotoba/oac/v1",
    "sonzaiVersion": "kotoba.sonzai/v1",
    "asOf": "2026-12-16",
    "issue": "KOTOBA-1045"
  },
  "generatedJsonSha256": {
    "profileJson": "a8e8e584f89ec4a14fac06e1b1551a9ce45c38354f688ccf68e1db46627093a1",
    "hardwareJson": "b0ef044f8443447f294c5c07b0d7fabdc6097e9caf1d75a7e1e031afeb112252"
  }
} as const;

export const KOTOBA_296_INVARIANTS = {
  "physicalScorePct": 0,
  "physicalAcceptanceStatus": "unverified",
  "strictHardwareVerified": false,
  "requiresOwnerPhysicalGate": true,
  "runtimeFallbackAllowed": false,
  "noAospRuntimeFallback": true,
  "runtimeFallbackToLineageOs": false,
  "noOtehonInReleaseRoute": true,
  "noLinuxVmPremise": true,
  "allowedVmKind": "awai-vm-android",
  "retiredVmKinds": [
    "awai-vm-linux",
    "lima-linux"
  ],
  "require512eLogicalSectors": true,
  "adrRefs": [
    "network-awai/network-awai-apex#ADR-0026-D18",
    "ADR-0011",
    "ADR-2608130100",
    "ADR-0093"
  ]
} as const;

export const REFERENCE_HARDWARE_7735HS = {
  "id": "amd-ryzen-7-7735hs-ref",
  "deviceId": "7735hs-shipment-1",
  "architecture": "x86_64",
  "cpuModel": "AMD Ryzen 7 7735HS",
  "cpuCodename": "Rembrandt-R",
  "smbiosUuid": "E17C4588-8669-66FC-1CAF-0C47A9609D20",
  "gpuModel": "AMD Radeon 680M",
  "gpuCodename": "Yellow Carp",
  "yellowCarpFirmwareBlobCount": 12,
  "yellowCarpFirmwarePaths": [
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
    "amdgpu/yellow_carp_vcn.bin"
  ],
  "diskBytes": 256060514304,
  "sectorFormat": "512e",
  "logicalSectorBytes": 512,
  "physicalSectorBytes": 4096,
  "reject4Kn": true,
  "gptDiskGuid": "DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D",
  "gptPartitionCount": 14,
  "ethernetDrivers": [
    "r8169",
    "e1000e",
    "igc"
  ],
  "uefiSecureBootKeys": [
    "PK-v1",
    "KEK-v1",
    "db-v1",
    "db-v2"
  ],
  "physicalScorePct": 0,
  "physicalAcceptanceStatus": "unverified",
  "strictHardwareVerified": false,
  "requiresOwnerPhysicalGate": true
} as const;

export const OTEHON_ORACLE_BASELINE = {
  "repository": "network-awai/awai-os",
  "lineageosVersion": "24.0",
  "androidVersion": "17",
  "manifestCommit": "913c6baa",
  "projectCount": 1264,
  "referenceTargets": [
    "lineage_virtio_x86_64",
    "lineage_Generic_x86_64_awai_ab",
    "lamu"
  ],
  "role": "read-only-differential-oracle",
  "runtimeFallbackAllowed": false,
  "oracleVm": {
    "vmKind": "awai-vm-android",
    "runtime": "android-17-cuttlefish",
    "hypervisor": "bare-metal-kvm",
    "hostAlias": "gad",
    "hostIp": "100.82.98.110",
    "retiredVmKinds": [
      "awai-vm-linux",
      "lima-linux"
    ]
  }
} as const;

export const AOSP_COMPAT_PROFILE_ANCHOR = {
  "profilePath": "distributions/aosp-compat/profile.kotoba",
  "schema": "aiueos.distribution.profile/v1",
  "id": "aosp-compat",
  "otehonRepository": "network-awai/awai-os",
  "manifestCommit": "913c6baa",
  "projectCount": 1264,
  "vmKind": "awai-vm-android",
  "allowLinuxVmPremise": false,
  "otehonRuntimeFallback": false,
  "otehonReleaseRoute": false,
  "countQemuAsCts": false,
  "unverifiedEqualsUnachieved": true,
  "receiptCidType": ":cid/compat-oracle-receipt",
  "oracleVectorFamilies": [
    "avb2-vbmeta-rollback",
    "ab-boot-control-slot-fallback",
    "gki-syscall-wx-and-cap-gate",
    "binder-selinux-grant-and-credential-cards",
    "apk-signing-block-v2-framing",
    "dex-header-and-adler32"
  ],
  "allowedOracleProps": [
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.codename",
    "ro.product.cpu.abi",
    "ro.boot.avb_version",
    "ro.boot.slot_suffix",
    "ro.hardware",
    "getenforce",
    "service-count"
  ]
} as const;

export const CUTTLEFISH_COMPAT_LAYERS = [
  {
    "order": 1,
    "surfaceId": "L0-uefi-avb2-ab-boot",
    "layer": "L0",
    "name": "UEFI Secure Boot + AVB 2.0 vbmeta + 14-part A/B boot_control",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:bootable/libbootloader+avb"
  },
  {
    "order": 2,
    "surfaceId": "L1-gki-syscall-wx-caps",
    "layer": "L1",
    "name": "GKI x86_64/aarch64 syscall W^X (-EACCES) & capability gating",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:kernel/virt/virtio"
  },
  {
    "order": 3,
    "surfaceId": "L2-nvme-512e-storage-fs",
    "layer": "L2",
    "name": "NVMe 512e block layer, dm-verity, userdata encryption & Awai FS (WNFS)",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:system/core/fs_mgr"
  },
  {
    "order": 4,
    "surfaceId": "L3-radeon680m-drm-gop",
    "layer": "L3",
    "name": "UEFI GOP & Radeon 680M Yellow Carp RDNA2 KMS/Vulkan display stack",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py"
  },
  {
    "order": 5,
    "surfaceId": "L4-nic-r8169-e1000e-netd",
    "layer": "L4",
    "name": "Ethernet (r8169 / e1000e / igc), DHCP & Green-Cross egress-off policy",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:packages/modules/Connectivity"
  },
  {
    "order": 6,
    "surfaceId": "L5-binder-selinux-grant",
    "layer": "L5",
    "name": "Binder IPC Parcel framing, SELinux -> kotoba.grant default-deny & Credential Cards",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/libs/binder"
  },
  {
    "order": 7,
    "surfaceId": "L6-apk-v2-dex-art-compat",
    "layer": "L6",
    "name": "APK Signing Block v2 framing & DEX (035/039/041) verification",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:art/libdexfile"
  },
  {
    "order": 8,
    "surfaceId": "L7-surfaceflinger-wayland-hwc",
    "layer": "L7",
    "name": "SurfaceFlinger / Wayland-HWC compositor & input pipeline",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger"
  },
  {
    "order": 9,
    "surfaceId": "L8-systemserver-lineage24",
    "layer": "L8",
    "name": "SystemServer (AMS/WMS/PMS/IMS/Power/Connectivity) & LineageOS 24 extensions",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk"
  },
  {
    "order": 10,
    "surfaceId": "L9-awai-meiji-manimani",
    "layer": "L9",
    "name": "Awai Home, Itonami Store, Manimani Bots, Green-Cross & Credential Cards",
    "weightBp": 100,
    "otehonOracleRef": "network-awai/awai-os@913c6baa:apps/meiji"
  }
] as const;

export const SCORECARD_V1_SUMMARY = {
  "schema": "aiueos.chromeos-scorecard.v1",
  "linearRef": "KOTOBA-1036",
  "verificationCharter": "KOTOBA-296",
  "requiredRowCount": 55,
  "requiredWeightSum": 100,
  "rowIds": [
    "A1",
    "A2",
    "A3",
    "A4",
    "A5",
    "B1",
    "B2",
    "B3",
    "C1",
    "C2",
    "C3",
    "C4",
    "C5",
    "C7",
    "C8",
    "C9",
    "C10",
    "D1",
    "D2",
    "D3",
    "D4",
    "D5",
    "D6",
    "D7",
    "D8",
    "E1",
    "E2",
    "E3",
    "E4",
    "E5",
    "E6",
    "E7",
    "F1",
    "F2",
    "F3",
    "F4",
    "F5",
    "F6",
    "G1",
    "G2",
    "G3",
    "G4",
    "G5",
    "H1",
    "H2",
    "H3",
    "H4",
    "I1",
    "I2",
    "I3",
    "I4",
    "I5",
    "I6",
    "I7",
    "I8"
  ]
} as const;

export const LINEAGE24_SURFACE_COUNTS = {
  "total": 36,
  "implementedInOracleOrQemu": 31,
  "remainingPreHardwareEngineeringGap": 0,
  "requiresPhysical7735hsOrThirdPartyReadback": 5
} as const;

export interface SonzaiLineage24SurfaceContract {
  readonly order: number;
  readonly id: string;
  readonly layer: string;
  readonly parentSurfaceId: string;
  readonly title: string;
  readonly otehonOracleRef: string;
  readonly oracleVectorFamily: string | null;
  readonly mappedScorecardRows: readonly string[];
  readonly category:
    | "implementedInOracleOrQemu"
    | "remainingPreHardwareEngineeringGap"
    | "requiresPhysical7735hsOrThirdPartyReadback";
  readonly evidenceGates: readonly string[];
  readonly rationale: string;
  readonly status: string;
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const LINEAGE24_SURFACES: readonly SonzaiLineage24SurfaceContract[] = [
  {
    "order": 1,
    "id": "L0.1-uefi-secure-boot-keys",
    "layer": "L0",
    "parentSurfaceId": "L0-uefi-avb2-ab-boot",
    "title": "UEFI Secure Boot product key hierarchy (PK-v1, KEK-v1, db-v1, db-v2)",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "A1",
      "G1",
      "G5"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateC_secureBootAvb2",
      "gateI_liveOvmfSecureBoot"
    ],
    "rationale": "4-tier PK-v1->KEK-v1->db-v1/db-v2 + dbx trust chain proven in Gate C crypto-sim AND real EDK2 OVMF UEFI Secure Boot positive (sbsign-signed PE32+ EFI execution) + negative (unsigned & 1-byte tampered Access Denied) proven live on gad KVM in Gate I; physical 7735HS UEFI NVRAM enrollment still requires owner gate.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 2,
    "id": "L0.2-avb2-vbmeta-rollback",
    "layer": "L0",
    "parentSurfaceId": "L0-uefi-avb2-ab-boot",
    "title": "AVB 2.0 vbmeta header integrity and monotonic anti-rollback enforcement",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    "oracleVectorFamily": "avb2-vbmeta-rollback",
    "mappedScorecardRows": [
      "G1",
      "H1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "AVB 2.0 vbmeta_a/b RSA-2048 signature, SHA-256 partition descriptors, and monotonic rollback anti-downgrade proven in both aosp-oracle-harness Family 1 and crypto-sim. AND Gate K widened domain K8 verifies on a stock Android 17 Cuttlefish reference the vbmeta SHA-256 digest, AVB 1.x, unlocked=>orange verified-boot state consistency, and dm-verity enforcing; a locked green boot stays not-run.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 3,
    "id": "L0.3-ab-boot-control-slot-fallback",
    "layer": "L0",
    "parentSurfaceId": "L0-uefi-avb2-ab-boot",
    "title": "14-partition A/B boot_control active slot selection and rollback fallback",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    "oracleVectorFamily": "ab-boot-control-slot-fallback",
    "mappedScorecardRows": [
      "H1",
      "H2",
      "H3"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Deterministic A/B boot_control 3->2->1->0 tries failover to slot b, mark_boot_successful, and Ed25519 awai_boot_state seal proven in oracle Family 2 and crypto-sim. AND Gate K widened domain K8 verifies on a stock Android 17 Cuttlefish reference the A/B slot suffix, ab_update, Virtual A/B, and the IBootControl HAL.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 4,
    "id": "L0.4-ram-live-initramfs-boot",
    "layer": "L0",
    "parentSurfaceId": "L0-uefi-avb2-ab-boot",
    "title": "7735HS RAM-live UEFI boot, USB install guard, and recovery image isolation",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:bootable/libbootloader+avb",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "A1",
      "A3",
      "A4",
      "A5",
      "H3"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateB_liveQemu",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Live QEMU/OVMF enumerates 512e NVMe (AIUEOS7735HS), Gate F proves SVR4 newc CPIO initramfs framing, Bionic ELF64 ET_DYN linker64 W^X/RELRO/RUNPATH contracts, USB second-install refusal, and recovery userdata isolation, AND Gate K proves live gad Cuttlefish linker64 W^X/RELRO, libc.so PT_TLS, and isolated linker namespaces; physical 7735HS boot still requires owner gate.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 5,
    "id": "L1.1-gki-x86_64-syscall-abi",
    "layer": "L1",
    "parentSurfaceId": "L1-gki-syscall-wx-caps",
    "title": "GKI x86_64 syscall dispatch and unknown-syscall -ENOSYS refusal",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    "oracleVectorFamily": "gki-syscall-wx-and-cap-gate",
    "mappedScorecardRows": [
      "A1",
      "G2"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "GKI x86_64 syscall dispatch and unknown-syscall -ENOSYS refusal verified in aosp-oracle-harness Family 3. AND Gate K widened domain K5 verifies on a stock Android 17 Cuttlefish reference the GKI android17 KMI release, x86_64 syscall ABI, erofs ro root, nosuid/nodev /data, hidepid /proc, and init core services from an unprivileged shell.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 6,
    "id": "L1.2-gki-aarch64-syscall-parity",
    "layer": "L1",
    "parentSurfaceId": "L1-gki-syscall-wx-caps",
    "title": "Dual-ISA aarch64 syscall parity contract against x86_64 reference",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    "oracleVectorFamily": "gki-syscall-wx-and-cap-gate",
    "mappedScorecardRows": [
      "G2"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix"
    ],
    "rationale": "Dual-ISA aarch64/x86_64 syscall parity contract verified in aosp-oracle-harness Family 3.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 7,
    "id": "L1.3-wx-mmap-mprotect-eacces",
    "layer": "L1",
    "parentSurfaceId": "L1-gki-syscall-wx-caps",
    "title": "Strict W^X enforcement on mmap/mprotect returning -EACCES",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    "oracleVectorFamily": "gki-syscall-wx-and-cap-gate",
    "mappedScorecardRows": [
      "G2"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix"
    ],
    "rationale": "Strict W^X enforcement returning -EACCES on PROT_WRITE|PROT_EXEC mmap/mprotect verified in aosp-oracle-harness Family 3.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 8,
    "id": "L1.4-capability-gate-eperm",
    "layer": "L1",
    "parentSurfaceId": "L1-gki-syscall-wx-caps",
    "title": "Privileged syscall capability gate returning -EPERM without grant",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:kernel/virt/virtio",
    "oracleVectorFamily": "gki-syscall-wx-and-cap-gate",
    "mappedScorecardRows": [
      "G2",
      "G4"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix"
    ],
    "rationale": "Privileged syscall capability gating returning -EPERM without explicit grant verified in aosp-oracle-harness Family 3.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 9,
    "id": "L2.1-nvme-512e-sector-geometry",
    "layer": "L2",
    "parentSurfaceId": "L2-nvme-512e-storage-fs",
    "title": "NVMe 512e logical sector enforcement (512 B logical / 4096 B physical; 4Kn rejected)",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateB_liveQemu",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "512e NVMe logical/physical sector geometry (512 B / 4096 B) verified live via QEMU QMP nvme0 and fail-closed 4Kn refusal across manifest, QEMU, and accept harnesses.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 10,
    "id": "L2.2-gpt-14-partition-ab-table",
    "layer": "L2",
    "parentSurfaceId": "L2-nvme-512e-storage-fs",
    "title": "Exact 14-partition A/B GPT geometry over 256,060,514,304 B NVMe disk",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F1",
      "A3",
      "H1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateB_liveQemu",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "Exact 256,060,514,304 B 14-partition A/B GPT image with protective MBR, primary/backup CRC32 headers, and FAT32 EFI partition built and verified live in QEMU/OVMF.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 11,
    "id": "L2.3-dm-verity-super-ro",
    "layer": "L2",
    "parentSurfaceId": "L2-nvme-512e-storage-fs",
    "title": "super dynamic partition layout and dm-verity read-only integrity",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F2",
      "G1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves Android super lp_metadata RO binary geometry, dm-verity v1 superblock + multi-level SHA-256 Merkle root integrity (bitflip refusal), and Treble VINTF AIDL/binder compatibility matrix enforcement; physical 7735HS mount still requires owner gate.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 12,
    "id": "L2.4-userdata-fscrypt-awai-wnfs",
    "layer": "L2",
    "parentSurfaceId": "L2-nvme-512e-storage-fs",
    "title": "userdata encryption at rest, USB storage mounting, and Awai FS (WNFS) durability",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:system/core/fs_mgr",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F2",
      "F5",
      "G3",
      "H4"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Gate F proves fscrypt v2 HKDF + AES-256-GCM authenticated encryption, 3-tier KeyMint/Keystore2 hardware-backed Ed25519 attestation chain (ADR-0093 zero-secret custody), and WNFS DAG-CBOR CIDv1 block durability; physical 7735HS storage still requires owner gate. AND Gate K widened domain K9 verifies on a stock Android 17 Cuttlefish reference file-based encryption (ro.crypto.type=file, encrypted) with inlinecrypt /data.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 13,
    "id": "L3.1-uefi-gop-preboot-framebuffer",
    "layer": "L3",
    "parentSurfaceId": "L3-radeon680m-drm-gop",
    "title": "UEFI GOP pre-boot framebuffer handoff and early console output",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "A1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateB_liveQemu",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "Pre-boot UEFI GOP display topology (bochs-display 0x1234:0x1111 under EDK2 OVMF q35) verified live via QMP PCI inspection.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 14,
    "id": "L3.2-yellow-carp-12-blobs-firmware",
    "layer": "L3",
    "parentSurfaceId": "L3-radeon680m-drm-gop",
    "title": "AMD Radeon 680M Yellow Carp 12-blob amdgpu firmware loading verification",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "A1",
      "A2"
    ],
    "category": "requiresPhysical7735hsOrThirdPartyReadback",
    "evidenceGates": [
      "gateA_manifest",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "All 12 amdgpu/yellow_carp_*.bin blobs are pinned in manifest/hardware spec, but loading them into physical AMD Radeon 680M (Yellow Carp RDNA2) silicon strictly requires physical 7735HS hardware and third-party readback.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 15,
    "id": "L3.3-rdna2-kms-drm-vulkan-output",
    "layer": "L3",
    "parentSurfaceId": "L3-radeon680m-drm-gop",
    "title": "RDNA2 KMS/DRM display modesetting, hotplug survival, external display scaling, and audio",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:android/desktop/pc-ab-device/pc-firmware.py",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "A2",
      "I3",
      "I4"
    ],
    "category": "requiresPhysical7735hsOrThirdPartyReadback",
    "evidenceGates": [
      "gateA_manifest",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "RDNA2 KMS/DRM modesetting, physical display hotplug survival, external display scaling, and hardware audio output cannot be emulated by QEMU bochs-display and strictly require physical 7735HS readback.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 16,
    "id": "L4.1-realtek-r8169-physical-nic",
    "layer": "L4",
    "parentSurfaceId": "L4-nic-r8169-e1000e-netd",
    "title": "Realtek r8169 primary physical GbE driver bring-up and DHCP lease",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F4",
      "C9"
    ],
    "category": "requiresPhysical7735hsOrThirdPartyReadback",
    "evidenceGates": [
      "gateA_manifest",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "Realtek r8169 primary physical GbE driver bring-up and real link DHCP lease strictly require physical 7735HS hardware and third-party readback.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 17,
    "id": "L4.2-intel-e1000e-igc-nic",
    "layer": "L4",
    "parentSurfaceId": "L4-nic-r8169-e1000e-netd",
    "title": "Intel e1000e (QEMU mimic and PCIe) and igc NIC driver parity + Wi-Fi/BT inventory",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "F3",
      "F4",
      "F6"
    ],
    "category": "requiresPhysical7735hsOrThirdPartyReadback",
    "evidenceGates": [
      "gateA_manifest",
      "gateB_liveQemu",
      "gateE_p5AcceptAndPhysicalHandoff"
    ],
    "rationale": "QEMU verifies e1000e PCI presence (0x8086:0x10d3) and PXE fallback, but physical Intel igc NIC, Wi-Fi (F3), and Bluetooth (F6) verification strictly require physical 7735HS hardware and third-party readback.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 18,
    "id": "L4.3-green-cross-default-egress-off",
    "layer": "L4",
    "parentSurfaceId": "L4-nic-r8169-e1000e-netd",
    "title": "Connectivity netd and Green-Cross ADR-2608130100 fail-closed default-egress-off gate",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:packages/modules/Connectivity",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "E2",
      "G4"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateB_liveQemu",
      "gateC_secureBootAvb2",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Green-Cross ADR-2608130100 fail-closed egress='off' and zero unreviewed fallback proven in 5-way custody verifier, QEMU user-net restrict=on, AND the 2026-12-29 isolated Awai OS / LineageOS 24 Cuttlefish K4 re-run (127.0.0.1:6521, WebView 157.0.8103.78, as-booted 8/0/0 + egress-off-control 8/0/0 across main table, all routing tables, and ConnectivityService per-network routes). The 2026-12-16 6520 baseline K4 Green-Cross verdict remains voided (greenCrossBaselineCounted=false).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 19,
    "id": "L5.1-binder-parcel-ipc-framing",
    "layer": "L5",
    "parentSurfaceId": "L5-binder-selinux-grant",
    "title": "Binder IPC Parcel header framing and transaction boundary verification",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    "oracleVectorFamily": "binder-selinux-grant-and-credential-cards",
    "mappedScorecardRows": [
      "G2"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Binder IPC Parcel header framing and transaction boundary verification proven in aosp-oracle-harness Family 4 AND live gad Cuttlefish 365-service Binder registry inspection (Gate K).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 20,
    "id": "L5.2-selinux-enforcing-baseline",
    "layer": "L5",
    "parentSurfaceId": "L5-binder-selinux-grant",
    "title": "SELinux Enforcing context intersection mapped to kotoba.grant capability policy",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    "oracleVectorFamily": "binder-selinux-grant-and-credential-cards",
    "mappedScorecardRows": [
      "G2",
      "G4"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "SELinux Enforcing context intersection mapped to kotoba.grant capability policy proven in oracle Family 4, 5-way Green-Cross verifier, AND live gad Cuttlefish getenforce=Enforcing + u:r:shell:s0 parity (Gate K).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 21,
    "id": "L5.3-kotoba-grant-default-deny",
    "layer": "L5",
    "parentSurfaceId": "L5-binder-selinux-grant",
    "title": "kotoba.grant default-deny permission broker (data-not-authority)",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    "oracleVectorFamily": "binder-selinux-grant-and-credential-cards",
    "mappedScorecardRows": [
      "G4",
      "D7"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "kotoba.grant default-deny permission broker (data-not-authority) proven in oracle Family 4, 5-way Green-Cross verifier, AND live gad Cuttlefish Binder/SELinux default-deny differential checks (Gate K).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 22,
    "id": "L5.4-credential-cards-keystore",
    "layer": "L5",
    "parentSurfaceId": "L5-binder-selinux-grant",
    "title": "ADR-0093 Credential Cards keystore-bound signing, passkey auth, and raw-key export refusal",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/libs/binder",
    "oracleVectorFamily": "binder-selinux-grant-and-credential-cards",
    "mappedScorecardRows": [
      "B1",
      "B2",
      "B3",
      "G5"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateC_secureBootAvb2",
      "gateD_aospOracleAndLineage24Matrix",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "ADR-0093 Credential Cards keystore-bound Ed25519 attestation, raw-key export refusal, and zero-secret receipt guard proven in oracle Family 4 and crypto-sim. AND Gate K widened domain K9 verifies on a stock Android 17 Cuttlefish reference the Keystore2/KeyMint/RKP/Gatekeeper/SecureClock/SharedSecret HAL stack; hardware TEE key custody stays not-run.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 23,
    "id": "L6.1-apk-sig-block-v2-framing",
    "layer": "L6",
    "parentSurfaceId": "L6-apk-v2-dex-art-compat",
    "title": "APK Signing Block v2 framing, magic validation, and digest tamper refusal",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:art/libdexfile",
    "oracleVectorFamily": "apk-signing-block-v2-framing",
    "mappedScorecardRows": [
      "G1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "APK Signing Block v2 magic, scheme ID 0x7109871a, size-header match, and tamper refusal proven in aosp-oracle-harness Family 5 AND live Cuttlefish pm + v2/v3 APK Signing Block inspection (Gate J & Gate K).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 24,
    "id": "L6.2-dex-035-039-041-adler32",
    "layer": "L6",
    "parentSurfaceId": "L6-apk-v2-dex-art-compat",
    "title": "DEX 035/039/041 header, file_size, and Adler-32 integrity verification",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:art/libdexfile",
    "oracleVectorFamily": "dex-header-and-adler32",
    "mappedScorecardRows": [
      "G1",
      "G2"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateD_aospOracleAndLineage24Matrix",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "DEX 035/039/041 magic, file_size, and Adler-32 integrity plus live gad Cuttlefish dalvikvm64 bit-exact execution parity against 16-opcode aosp_dex_art_vm (5/5 positive, 4/4 negative fail-closed) proven in oracle Family 6, Gate J, AND Gate K.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 25,
    "id": "L6.3-art-kotoba-isolation-boundary",
    "layer": "L6",
    "parentSurfaceId": "L6-apk-v2-dex-art-compat",
    "title": "Kotoba/Amu selfhost-only isolation boundary with zero Otehon runtime fallback (AWAI-160)",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:art/libdexfile",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "G2",
      "E7"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateD_aospOracleAndLineage24Matrix",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateJ_zygoteArtDexOracle",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Gate F proves ART OAT/VDEX/DEX 041 alignment and AWAI-160 / ADR-0026 D18 Kotoba/Amu selfhost isolation AND Gate J + Gate K verify live gad Cuttlefish zygote64/system_server privilege topology, app_process64/linker64 ELF64, and dalvikvm64 differential isolation with zero Otehon runtime fallback.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 26,
    "id": "L7.1-surfaceflinger-wayland-hwc",
    "layer": "L7",
    "parentSurfaceId": "L7-surfaceflinger-wayland-hwc",
    "title": "SurfaceFlinger / Wayland-HWC compositor surface management and window controls",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "C2",
      "C3",
      "C4",
      "C5",
      "C10"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Gate F proves SurfaceFlinger BufferQueue slot FSM, 64B-aligned sealed DMA-BUF W^X framebuffers, HWComposer viewport-clipped damage rects, cross-UID isolation, and monotonic Wayland wl_surface commit serials AND Gate K verifies live gad Cuttlefish SurfaceFlinger HWC display 0 + 1920x1080 display bounds; physical RDNA2 display output stays gated at L3.3.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 27,
    "id": "L7.2-input-kbd-pointer-ime-jp",
    "layer": "L7",
    "parentSurfaceId": "L7-surfaceflinger-wayland-hwc",
    "title": "Keyboard, pointer/wheel, touchpad gestures, text editing, and Japanese IME input",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "D1",
      "D2",
      "D3",
      "D4",
      "D5",
      "D6"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui"
    ],
    "rationale": "Gate G proves headless evdev/HID/touchpad/UTF-8/Japanese IME protocol contracts AND Gate H proves live Android 17 Awai OS Cuttlefish (vsoc_x86_64_only, 127.0.0.1:6520) SurfaceFlinger/HWComposer active layers, input/IME layers, active display bounds/refresh, and non-blank PNG screencap metadata (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 28,
    "id": "L7.3-clipboard-dnd-a11y-scaling",
    "layer": "L7",
    "parentSurfaceId": "L7-surfaceflinger-wayland-hwc",
    "title": "Permissioned clipboard, drag-and-drop, high-contrast, screen reader, low-vision scaling, keyboard-only nav",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/native/services/surfaceflinger",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "D7",
      "D8",
      "I5",
      "I6",
      "I7",
      "I8"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves permissioned focused clipboard & ADR-0093 MIME filtering, narrowed DnD URI grants, WCAG 2.1 contrast/a11y tree acyclicity, and AudioFlinger/TinyALSA/MediaCodec bounded ring-buffer zero-C sandbox invariants.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 29,
    "id": "L8.1-ams-wms-window-lifecycle",
    "layer": "L8",
    "parentSurfaceId": "L8-systemserver-lineage24",
    "title": "ActivityManagerService and WindowManagerService process/window lifecycle parity",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "C1",
      "C2",
      "C3",
      "C4",
      "C5",
      "C7"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Gate F proves Android init.rc service parsing, root/CAP_SYS_ADMIN refusal, five-way capability grant intersection, AMS Activity lifecycle FSM, and WMS anti-tapjacking overlay enforcement. AND Gate K widened domain K7 verifies on a stock Android 17 Cuttlefish reference the persistent system_server (UID 1000), WMS default display 0, and PMS system packages.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 30,
    "id": "L8.2-pms-ims-power-connectivity",
    "layer": "L8",
    "parentSurfaceId": "L8-systemserver-lineage24",
    "title": "PackageManager, InputManager, PowerManager (suspend/resume, battery), and ConnectivityService",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "C8",
      "C9",
      "I1",
      "I2"
    ],
    "category": "requiresPhysical7735hsOrThirdPartyReadback",
    "evidenceGates": [
      "gateA_manifest",
      "gateE_p5AcceptAndPhysicalHandoff",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "ACPI suspend/resume (I1) and battery/power management (I2) on AMD Ryzen 7 7735HS strictly require physical 7735HS hardware and third-party readback. Gate K widened domain K7 verifies PowerManager wakefulness and PMS on a stock Android 17 Cuttlefish reference only; physical I1/I2 stay owner-gated.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 31,
    "id": "L8.3-lineage-sdk-trust-privacy",
    "layer": "L8",
    "parentSurfaceId": "L8-systemserver-lineage24",
    "title": "LineageOS 24 lineage-sdk and Trust / Privacy Guard differential semantics",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "G4",
      "C7",
      "C8"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves LineageOS 24 Trust GREEN & Privacy Guard default-deny semantics plus Netd DNS-over-TLS (RFC 7858 TLS 1.3 SPKI pin) and eBPF default-DROP egress-off bytecode verification (ADR-2608130100).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 32,
    "id": "L8.4-seedvault-lineage-updater",
    "layer": "L8",
    "parentSurfaceId": "L8-systemserver-lineage24",
    "title": "LineageOS 24 Seedvault backup/restore and A/B signed Updater differential contract",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:frameworks/base+lineage-sdk",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "H1",
      "H2",
      "H4"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateC_secureBootAvb2",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves APEX/PackageManager ZIP CRC-32 + Ed25519 signature & anti-downgrade gate, Seedvault AES-256-GCM encrypted backup chunks, and LineageOS CrAU v2 signed A/B OTA payload verification.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 33,
    "id": "L9.1-awai-home-meiji-shell",
    "layer": "L9",
    "parentSurfaceId": "L9-awai-meiji-manimani",
    "title": "Awai Home (network.awai.home) Meiji launcher, dock, notifications, and settings shell",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:apps/meiji",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "C1",
      "C7",
      "C8",
      "C9",
      "C10"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui"
    ],
    "rationale": "Gate G proves Awai Home (network.awai.home) headless Meiji launcher/dock/notification/settings 5-way capability grant contracts AND Gate H proves live Android 17 Awai OS Cuttlefish (127.0.0.1:6520) active com.android.systemui, network.awai.home, com.android.launcher3 processes, packages, and live window focus (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 34,
    "id": "L9.2-itonami-store-signed-cid",
    "layer": "L9",
    "parentSurfaceId": "L9-awai-meiji-manimani",
    "title": "Itonami Store (network.awai.store) signed content-addressed application admission",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:apps/meiji",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "G1",
      "E7"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves Itonami Store (network.awai.store) DAG-CBOR CIDv1 content-addressed admission, Ed25519 publisher trust & CRL revocation, capability budget enforcement, and Green-Cross egress-off checks.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 35,
    "id": "L9.3-manimani-bots-workspace",
    "layer": "L9",
    "parentSurfaceId": "L9-awai-meiji-manimani",
    "title": "Manimani Bots (network.itonami.app) primary Awai VM front-door workspace and receipts",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:apps/meiji",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "E7",
      "C1",
      "B1"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateF_lineage24GapSurfaceVerifiers"
    ],
    "rationale": "Gate F proves Manimani Bots (network.itonami.app) OSDK Decision Receipt DAG-CBOR hash-chain continuity, Ed25519 signatures, strict requiresOwner=true isolation, ADR-0093 zero-secret custody, and Green-Cross egress-off.",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 36,
    "id": "L9.4-browser-cssom-dapp-launch",
    "layer": "L9",
    "parentSurfaceId": "L9-awai-meiji-manimani",
    "title": "Shared Browser/CSSOM HTTPS, JavaScript, tabs, file picker, media playback, and dapp launch",
    "otehonOracleRef": "network-awai/awai-os@913c6baa:apps/meiji",
    "oracleVectorFamily": null,
    "mappedScorecardRows": [
      "E1",
      "E2",
      "E3",
      "E4",
      "E5",
      "E6",
      "E7"
    ],
    "category": "implementedInOracleOrQemu",
    "evidenceGates": [
      "gateA_manifest",
      "gateG_uiShellHeadlessContracts",
      "gateH_cuttlefishInteractiveGui",
      "gateK_ctsVtsDifferentialOracle"
    ],
    "rationale": "Gate G proves shared Browser/WebView 157 headless HTTPS/CSP/file-picker/codec/Green-Cross contracts AND Gate H + Gate K prove live Android 17 Awai OS Cuttlefish (127.0.0.1:6520) com.android.webview 157.x valid provider, org.chromium.webview_shell, and sandboxed WebView renderer processes (interactiveCuttlefishGuiVerified=true); still 0% physical 7735HS score (KOTOBA-296).",
    "status": "unverified",
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  }
] as const;

export interface SonzaiP5ReadinessGateContract {
  readonly order: number;
  readonly gate: string;
  readonly gateKey: string;
  readonly title: string;
  readonly actionRef: string;
  readonly toolPath: string;
  readonly committedEvidencePath: string | null;
  readonly expectedReceiptCidType: string;
  readonly evidenceLevels: readonly string[];
  readonly childReceiptKeys: readonly string[];
  readonly negativeFailureCodes: readonly string[];
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const EXPECTED_CHILD_RECEIPT_COUNT = 25 as const;

export const P5_READINESS_GATES: readonly SonzaiP5ReadinessGateContract[] = [
  {
    "order": 1,
    "gate": "A",
    "gateKey": "gateA_manifest",
    "title": "P5 RAM-Live Manifest (55 Scorecard Rows, 36 Surfaces, 12 Blobs, 14 GPT)",
    "actionRef": ":action/run-gate-a",
    "toolPath": "tools/build-7735hs-p5-manifest.mts",
    "committedEvidencePath": null,
    "expectedReceiptCidType": ":cid/p5-7735hs-ram-live-manifest",
    "evidenceLevels": [
      "design"
    ],
    "childReceiptKeys": [
      "manifest"
    ],
    "negativeFailureCodes": [
      "ERR_SOURCE_HASH_TAMPER",
      "ERR_MANIFEST_DIGEST_MISMATCH",
      "ERR_DISK_SIZE_MISMATCH",
      "ERR_GPT_LAYOUT_MISMATCH",
      "ERR_SECTOR_SIZE_NOT_512E",
      "ERR_SECURE_BOOT_KEY_MISMATCH",
      "ERR_YELLOW_CARP_FIRMWARE_MISMATCH",
      "ERR_NIC_INVENTORY_MISMATCH",
      "ERR_SCORECARD_WEIGHT_SUM",
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      "ERR_SURFACE_COUNT_MISMATCH",
      "ERR_PHYSICAL_GATE_VIOLATION",
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "ERR_OTEHON_RUNTIME_FALLBACK"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 2,
    "gate": "B",
    "gateKey": "gateB_liveQemu",
    "title": "Live QEMU / EDK2 OVMF + 512e 14-Part NVMe QMP Smoke",
    "actionRef": ":action/run-gate-b",
    "toolPath": "tools/run-7735hs-live-qemu.mts",
    "committedEvidencePath": "docs/evidence/7735hs-live-qemu-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-live-qemu-ovmf-receipt",
    "evidenceLevels": [
      "qemu"
    ],
    "childReceiptKeys": [
      "liveQemuDryRun",
      "liveQemuCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_SECTOR_SIZE_NOT_512E",
      "ERR_GPT_LAYOUT_INVALID",
      "ERR_GPT_VERIFY_FAILED",
      "ERR_QMP_PCI_TOPOLOGY_INCOMPLETE",
      "ERR_QMP_BLOCK_INCOMPLETE",
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "ERR_OTEHON_RUNTIME_FALLBACK",
      "ERR_EVIDENCE_CONFLATION",
      "ERR_FORBIDDEN_PHYSICAL_HOST"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 3,
    "gate": "C",
    "gateKey": "gateC_secureBootAvb2",
    "title": "UEFI Secure Boot, AVB 2.0, A/B Failover & Green-Cross Crypto-Sim",
    "actionRef": ":action/run-gate-c",
    "toolPath": "tools/verify-7735hs-secure-boot-avb.mts",
    "committedEvidencePath": "docs/evidence/7735hs-secureboot-avb2-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-secureboot-avb2-receipt",
    "evidenceLevels": [
      "crypto-sim"
    ],
    "childReceiptKeys": [
      "secureBootAvbDryRun",
      "secureBootAvbCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_SB_UNTRUSTED_PK_ROOT",
      "ERR_SB_UNTRUSTED_KEK_SIGNER",
      "ERR_SB_UNTRUSTED_DB_SIGNER",
      "ERR_SB_DBX_REVOKED",
      "ERR_AVB_ROLLBACK_DOWNGRADE",
      "ERR_AB_FAILOVER_FAILED",
      "ERR_NO_BOOTABLE_SLOT",
      "ERR_GREEN_CROSS_EGRESS_FORBIDDEN",
      "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
      "ERR_ADR0093_SECRET_LEAK_DETECTED",
      "ERR_PHYSICAL_GATE_VIOLATION"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 4,
    "gate": "D",
    "gateKey": "gateD_aospOracleAndLineage24Matrix",
    "title": "AOSP Golden Differential Oracle (6 Families / 23 Cases) & 36-Surface Matrix",
    "actionRef": ":action/run-gate-d",
    "toolPath": "tools/aosp-oracle-harness.mts",
    "committedEvidencePath": null,
    "expectedReceiptCidType": ":cid/compat-oracle-receipt",
    "evidenceLevels": [
      "cuttlefish-oracle"
    ],
    "childReceiptKeys": [
      "aospOracle"
    ],
    "negativeFailureCodes": [
      "ERR_PROFILE_CHARTER_INVALID",
      "ERR_AVB_ROLLBACK_DOWNGRADE",
      "ERR_NO_BOOTABLE_SLOT",
      "ERR_SYSCALL_WX_EACCES",
      "ERR_SYSCALL_CAP_EPERM",
      "ERR_SYSCALL_ENOSYS",
      "ERR_BINDER_INVALID_PARCEL",
      "ERR_SELINUX_DENY",
      "ERR_GRANT_DEFAULT_DENY",
      "ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN",
      "ERR_APK_SIG_BLOCK_DIGEST_MISMATCH",
      "ERR_DEX_ADLER32_MISMATCH",
      "ERR_QEMU_CONFLATED_WITH_CTS",
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "ERR_OTEHON_RUNTIME_FALLBACK"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 5,
    "gate": "E",
    "gateKey": "gateE_p5AcceptAndPhysicalHandoff",
    "title": "P5 Accept (qemu-mimic & cuttlefish-diff) + Physical Handoff Schema",
    "actionRef": ":action/run-gate-e",
    "toolPath": "tools/p5-7735hs-accept.mts",
    "committedEvidencePath": null,
    "expectedReceiptCidType": ":cid/p5-7735hs-acceptance-receipt",
    "evidenceLevels": [
      "qemu",
      "cuttlefish-oracle"
    ],
    "childReceiptKeys": [
      "p5AcceptQemuMimic",
      "p5AcceptCuttlefishDiff"
    ],
    "negativeFailureCodes": [
      "ERR_EVIDENCE_CONFLATION",
      "ERR_SECTOR_SIZE_NOT_512E",
      "ERR_THIRD_PARTY_READBACK_REQUIRED",
      "ERR_THIRD_PARTY_SELF_ATTESTATION",
      "ERR_THIRD_PARTY_DIGEST_MISMATCH",
      "ERR_SCORECARD_WEIGHT_SUM",
      "ERR_SCORECARD_ROWS_INCOMPLETE",
      "ERR_CPUID_MISMATCH",
      "ERR_SMBIOS_UUID_MISMATCH",
      "ERR_RETIRED_LINUX_VM_PREMISE",
      "ERR_OTEHON_RUNTIME_FALLBACK"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 6,
    "gate": "F",
    "gateKey": "gateF_lineage24GapSurfaceVerifiers",
    "title": "LineageOS 24 Gap-Surface Protocol Verifiers (11 Surfaces, 76 Checks)",
    "actionRef": ":action/run-gate-f",
    "toolPath": "tools/verify-lineageos24-gap-surfaces.mts",
    "committedEvidencePath": "docs/evidence/7735hs-lineageos24-gap-closure-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-lineageos24-gap-closure-receipt",
    "evidenceLevels": [
      "protocol-verifier"
    ],
    "childReceiptKeys": [
      "lineage24GapClosureDryRun",
      "lineage24GapClosureCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_CPIO_BAD_MAGIC",
      "ERR_APEX_BAD_SIGNATURE",
      "ERR_APEX_VERSION_DOWNGRADE",
      "ERR_AMS_ILLEGAL_TRANSITION",
      "ERR_A11Y_CONTRAST_TOO_LOW",
      "ERR_CLIPBOARD_PERMISSION_DENIED",
      "ERR_AWAI160_NON_SELFHOST_RUNTIME",
      "ERR_ADR0093_KEY_EXPORT_FORBIDDEN",
      "ERR_PHYSICAL_GATE_VIOLATION",
      "ERR_RETIRED_LINUX_VM_PREMISE"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 7,
    "gate": "G",
    "gateKey": "gateG_uiShellHeadlessContracts",
    "title": "UI / Shell / WebView 157 Headless Protocol Contracts (3 Surfaces, 32 Checks)",
    "actionRef": ":action/run-gate-g",
    "toolPath": "tools/verify-lineageos24-ui-shell-contracts.mts",
    "committedEvidencePath": "docs/evidence/7735hs-ui-shell-contracts-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-ui-shell-contracts-receipt",
    "evidenceLevels": [
      "headless-protocol-contract"
    ],
    "childReceiptKeys": [
      "uiShellContractsDryRun",
      "uiShellContractsCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_ANTI_INFLATION_GUI_UNVERIFIED",
      "ERR_EVDEV_INVALID_KEY_VALUE",
      "ERR_UTF8_MALFORMED_SEQUENCE",
      "ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN",
      "ERR_CSP_UNSAFE_DIRECTIVE_FORBIDDEN",
      "ERR_FILE_PICKER_PATH_TRAVERSAL",
      "ERR_DAPP_CAPABILITY_UNGRANTED",
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      "ERR_ADR0093_KEY_EXPORT_FORBIDDEN"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 8,
    "gate": "H",
    "gateKey": "gateH_cuttlefishInteractiveGui",
    "title": "Live Android 17 Awai OS Cuttlefish Interactive GUI (3/3: L7.2, L9.1, L9.4)",
    "actionRef": ":action/run-gate-h",
    "toolPath": "tools/verify-cuttlefish-interactive-gui.mts",
    "committedEvidencePath": "docs/evidence/7735hs-cuttlefish-gui-live-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-cuttlefish-gui-live-receipt",
    "evidenceLevels": [
      "cuttlefish"
    ],
    "childReceiptKeys": [
      "cuttlefishGuiDryRun",
      "cuttlefishGuiCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_FORBIDDEN_ADB_SERIAL",
      "ERR_FORBIDDEN_PHYSICAL_HOST",
      "ERR_CUTTLEFISH_DEVICE_MISMATCH",
      "ERR_CUTTLEFISH_RELEASE_MISMATCH",
      "ERR_SCREENCAP_BLANK_OR_LOW_ENTROPY",
      "ERR_L72_DISPLAY_NOT_ON",
      "ERR_L91_WINDOW_FOCUS_MISSING",
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      "ERR_PHYSICAL_GATE_VIOLATION"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 9,
    "gate": "I",
    "gateKey": "gateI_liveOvmfSecureBoot",
    "title": "Live gad KVM EDK2 OVMF UEFI Secure Boot (3/3 Trials, ZERO_PRIVATE_KEYS)",
    "actionRef": ":action/run-gate-i",
    "toolPath": "tools/verify-live-ovmf-secureboot.mts",
    "committedEvidencePath": "docs/evidence/7735hs-live-ovmf-secureboot-20261215.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-live-ovmf-secureboot-receipt",
    "evidenceLevels": [
      "qemu"
    ],
    "childReceiptKeys": [
      "liveOvmfSecureBootDryRun",
      "liveOvmfSecureBootCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_INVALID_PE32PLUS_IMAGE",
      "ERR_POSITIVE_SIGNED_TRIAL_FAILED",
      "ERR_NEGATIVE_TRIAL_EXECUTED_UNEXPECTEDLY",
      "ERR_NEGATIVE_TRIAL_MISSING_REFUSAL_EVIDENCE",
      "ERR_TAMPER_DIFF_MISMATCH",
      "ERR_ADR0093_SECRET_LEAK_DETECTED",
      "ERR_PHYSICAL_GATE_VIOLATION",
      "ERR_RETIRED_LINUX_VM_PREMISE"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 10,
    "gate": "J",
    "gateKey": "gateJ_zygoteArtDexOracle",
    "title": "Live gad Cuttlefish Zygote64 / ART dalvikvm64 / DEX 035 / APK v2+v3 Oracle",
    "actionRef": ":action/run-gate-j",
    "toolPath": "tools/verify-zygote-art-dex-oracle.mts",
    "committedEvidencePath": "docs/evidence/7735hs-zygote-art-oracle-20261216.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-zygote-art-oracle-receipt",
    "evidenceLevels": [
      "cuttlefish"
    ],
    "childReceiptKeys": [
      "zygoteArtOracleDryRun",
      "zygoteArtOracleCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_ZYGOTE_TOPOLOGY_INVALID",
      "ERR_ZYGOTE_CAPABILITY_ESCALATION",
      "ERR_APP_PROCESS_ELF_INVALID",
      "ERR_DALVIKVM_PARITY_MISMATCH",
      "ERR_DALVIKVM_NEGATIVE_NOT_REFUSED",
      "ERR_DEX_ADLER32_MISMATCH",
      "ERR_DEX_ILLEGAL_OPCODE",
      "ERR_APK_V1_ONLY_REFUSED",
      "ERR_APK_SIGNER_DOWNGRADE_REFUSED",
      "ERR_REMOTE_TMP_CLEANUP_FAILED",
      "ERR_PHYSICAL_GATE_VIOLATION"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  },
  {
    "order": 11,
    "gate": "K",
    "gateKey": "gateK_ctsVtsDifferentialOracle",
    "title": "Live gad Cuttlefish CTS/VTS Differential Oracle (K1-K11 + K4 Awai OS + AIUEOS-Subject KVM)",
    "actionRef": ":action/run-gate-k",
    "toolPath": "tools/verify-cts-vts-differential-oracle.mts",
    "committedEvidencePath": "docs/evidence/7735hs-cts-vts-oracle-20261216.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-cts-vts-oracle-receipt",
    "evidenceLevels": [
      "cuttlefish",
      "kvm"
    ],
    "childReceiptKeys": [
      "ctsVtsOracleDryRun",
      "ctsVtsOracleCommitted",
      "ctsVtsWidenedCommitted",
      "ctsVtsK4RerunCommitted",
      "ctsVtsAiueosSubjectCommitted",
      "ctsVtsK10CddCommitted",
      "ctsVtsK11FrameworkMeijiCommitted"
    ],
    "negativeFailureCodes": [
      "ERR_FORBIDDEN_ADB_SERIAL",
      "ERR_CUTTLEFISH_DEVICE_MISMATCH",
      "ERR_CUTTLEFISH_RELEASE_MISMATCH",
      "ERR_SELINUX_NOT_ENFORCING",
      "ERR_KOTOBA_GRANT_DEFAULT_DENY",
      "ERR_ELF64_WX_VIOLATION",
      "ERR_ELF64_EXEC_STACK_FORBIDDEN",
      "ERR_BIONIC_PT_TLS_MISSING",
      "ERR_LINKER_NAMESPACE_NOT_ISOLATED",
      "ERR_APK_V1_ONLY_REFUSED",
      "ERR_WEBVIEW_VERSION_TOO_OLD",
      "ERR_GREEN_CROSS_EGRESS_ROUTE_DETECTED",
      "ERR_PHYSICAL_GATE_VIOLATION",
      "ERR_SELINUX_CONTEXT_INVALID",
      "ERR_REFERENCE_IMAGE_UNRECORDED",
      "ERR_WIDENED_CHECK_FAILED",
      "ERR_WIDENED_COUNT_INFLATION",
      "ERR_WIDENED_NOT_RUN_WITHOUT_REASON",
      "ERR_GREEN_CROSS_ROUTE_SOURCE_UNOBSERVED",
      "ERR_K4_NETWORK_STATE_UNSETTLED"
    ],
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  }
] as const;

export interface SonzaiPhysicalPreflightInventoryContract {
  readonly displayName: string;
  readonly preflightId: string;
  readonly title: string;
  readonly actionRef: string;
  readonly toolPath: string;
  readonly committedEvidencePath: string;
  readonly expectedReceiptCidType: string;
  readonly policyRules: readonly string[];
  readonly targetDeviceClass: string;
  readonly expectedAbi: "x86_64";
  readonly allowedChannels: readonly string[];
  readonly cometQHost: string;
  readonly cometQIp: string;
  readonly requiredInventoryFields: readonly string[];
  readonly failClosedStatus: "blocked-unverified-inventory";
  readonly zeroNvmeWrites: true;
  readonly zeroOsFlashing: true;
  readonly physicalScorePct: 0;
  readonly strictHardwareVerified: false;
  readonly requiresOwnerPhysicalGate: true;
}

export const PHYSICAL_PREFLIGHT_INVENTORY_CONTRACTS: readonly SonzaiPhysicalPreflightInventoryContract[] = [
  {
    "displayName": "7735HS Comet Q & Lab LAN Rule (1)/(8) Inventory Pre-Flight Contract",
    "preflightId": "7735hs-cometq-inventory",
    "title": "Non-Destructive Rule (1)/(8) Comet Q & Lab LAN 7735HS Inventory Pre-Flight Verifier",
    "actionRef": ":action/probe-7735hs-cometq-inventory",
    "toolPath": "tools/probe-7735hs-cometq-inventory.mts",
    "committedEvidencePath": "docs/evidence/7735hs-cometq-inventory-20261229.json",
    "expectedReceiptCidType": ":cid/p5-7735hs-cometq-inventory-receipt",
    "policyRules": [
      "owner-gates-policy.mts#owned-device-verification",
      "owner-gates-policy.mts#device-access-channel"
    ],
    "targetDeviceClass": "pc-7735hs-awai-os",
    "expectedAbi": "x86_64",
    "allowedChannels": [
      "comet-q",
      "lab-lan"
    ],
    "cometQHost": "glkvm.local",
    "cometQIp": "192.168.1.34",
    "requiredInventoryFields": [
      "serialSha256",
      "abi",
      "imageSha256",
      "stopConditions",
      "rollbackPathVerified"
    ],
    "failClosedStatus": "blocked-unverified-inventory",
    "zeroNvmeWrites": true,
    "zeroOsFlashing": true,
    "physicalScorePct": 0,
    "strictHardwareVerified": false,
    "requiresOwnerPhysicalGate": true
  }
] as const;

export const P5_GATE_ACTIONS = [
  {
    "actionId": ":action/run-gate-a",
    "effectRow": [
      ":verify/manifest"
    ],
    "capabilities": [
      ":host/verify-manifest"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate A: builds and verifies the P5 RAM-live manifest CID binding profile, hardware, 55 scorecard rows, and 36 surfaces."
  },
  {
    "actionId": ":action/run-gate-b",
    "effectRow": [
      ":verify/qemu-ovmf"
    ],
    "capabilities": [
      ":host/verify-qemu-ovmf"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate B: verifies QEMU q35 + EDK2 OVMF + 512e 14-part NVMe GPT + QMP PCI/block/serial telemetry."
  },
  {
    "actionId": ":action/run-gate-c",
    "effectRow": [
      ":verify/secure-boot-avb2"
    ],
    "capabilities": [
      ":host/verify-secure-boot-avb2"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate C: verifies UEFI Secure Boot chain, AVB 2.0 rollback, A/B slot failover, Green-Cross, and Credential Cards crypto-sim."
  },
  {
    "actionId": ":action/run-gate-d",
    "effectRow": [
      ":verify/aosp-oracle"
    ],
    "capabilities": [
      ":host/verify-aosp-oracle"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate D: runs the 6-family 23-case AOSP/LineageOS 24 Golden Differential Oracle and builds the 36-surface conformance matrix."
  },
  {
    "actionId": ":action/run-gate-e",
    "effectRow": [
      ":verify/p5-accept"
    ],
    "capabilities": [
      ":host/verify-p5-accept"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate E: verifies qemu-mimic and cuttlefish-diff P5 acceptance baselines plus the fail-closed physical handoff schema."
  },
  {
    "actionId": ":action/run-gate-f",
    "effectRow": [
      ":verify/gap-surfaces"
    ],
    "capabilities": [
      ":host/verify-gap-surfaces"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate F: executes the 11-surface 76-check LineageOS 24 protocol gap verifiers."
  },
  {
    "actionId": ":action/run-gate-g",
    "effectRow": [
      ":verify/ui-shell-contracts"
    ],
    "capabilities": [
      ":host/verify-ui-shell-contracts"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate G: verifies headless UI/Shell/WebView 157 protocol contracts across L7.2, L9.1, and L9.4 without GUI score inflation."
  },
  {
    "actionId": ":action/run-gate-h",
    "effectRow": [
      ":verify/cuttlefish-gui"
    ],
    "capabilities": [
      ":host/verify-cuttlefish-gui"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate H: verifies live Android 17 Awai OS Cuttlefish interactive GUI on bare-metal KVM gad (3/3 closing L7.2, L9.1, L9.4)."
  },
  {
    "actionId": ":action/run-gate-i",
    "effectRow": [
      ":verify/live-ovmf-secboot"
    ],
    "capabilities": [
      ":host/verify-live-ovmf-secboot"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate I: verifies live gad KVM EDK2 OVMF UEFI Secure Boot 3/3 positive signed and unsigned/1-byte tampered refusal with ZERO_PRIVATE_KEYS."
  },
  {
    "actionId": ":action/run-gate-j",
    "effectRow": [
      ":verify/zygote-art-dex-oracle"
    ],
    "capabilities": [
      ":host/verify-zygote-art-dex-oracle"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate J: verifies live gad Cuttlefish Zygote64, ART dalvikvm64, 16-opcode DEX 035 parity (5/5 positive, 4/4 negative), and APK v2+v3 signing blocks."
  },
  {
    "actionId": ":action/run-gate-k",
    "effectRow": [
      ":verify/cts-vts-differential-oracle"
    ],
    "capabilities": [
      ":host/verify-cts-vts-differential-oracle"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Gate K: executes read-only live gad Cuttlefish CTS/VTS subset differential oracle (Binder/SELinux/kotoba.grant, Bionic linker64/libc PT_TLS/namespaces, Zygote64/ART/APK v2+v3, SurfaceFlinger/WebView 157/Green-Cross egress-off), widened domains K5-K9 measured on isolated Awai OS / LineageOS 24 Android 17 Cuttlefish (vsoc_x86_64, 127.0.0.1:6521, build 1797949180, 33 pass / 0 fail / 5 not-run; both LineageOS K7 checks pass), the K4 re-run (WebView 157.0.8103.78, as-booted 8/0/0 + egress-off-control 8/0/0 across main table, all routing tables, and ConnectivityService per-network routes; baseline 2026-12-16 6520 Green-Cross stays voided), and AIUEOS-subject (KERNEL_M3_7735HS.ELF from kotoba a6116ec6b on isolated gad KVM: 2 pass / 0 fail / 58 not-run CTS/VTS + 8 pass / 0 fail / 0 not-run separated kernel-layer sub-checks with countedAsCtsVts=false)."
  },
  {
    "actionId": ":action/probe-7735hs-cometq-inventory",
    "effectRow": [
      ":verify/cometq-inventory-preflight"
    ],
    "capabilities": [
      ":host/probe-cometq-inventory-readonly"
    ],
    "modes": [
      "validate-only",
      "validate-and-execute"
    ],
    "receiptRequired": true,
    "authoritySource": "host-grant-intersection",
    "meaning": "Non-destructive Rule (1)/(8) Comet Q and Lab LAN 7735HS inventory pre-flight (zero NVMe writes, zero OS flashing, fail-closed blocked-unverified-inventory)."
  }
] as const;

export const SONZAI_PROJECTIONS = [
  {
    "id": ":proj/distribution-profile-json",
    "target": "distributions/7735hs-lineageos24/profile.json",
    "sourceClasses": [
      ":aiueos/DistributionProfile",
      ":aiueos/OtehonOracle",
      ":aiueos/CuttlefishCompatLayer",
      ":aiueos/ScorecardRow"
    ],
    "deterministic": true,
    "lossDeclaration": [
      "JSON projection omits Kotoba keyword/symbol tags, n-ary relation roles, and IPLD DAG-CBOR ontology structure while preserving 100% byte-identical profile JSON."
    ],
    "meaning": "Deterministic JSON projection generating distributions/7735hs-lineageos24/profile.json."
  },
  {
    "id": ":proj/hardware-7735hs-json",
    "target": "distributions/7735hs-lineageos24/hardware-7735hs.json",
    "sourceClasses": [
      ":aiueos/HardwareProfile",
      ":aiueos/GpuFirmwareBlob",
      ":aiueos/GptPartition"
    ],
    "deterministic": true,
    "lossDeclaration": [
      "JSON projection omits Kotoba keyword/symbol tags and physical-gate ontology invariants while preserving 100% byte-identical hardware-7735hs JSON."
    ],
    "meaning": "Deterministic JSON projection generating distributions/7735hs-lineageos24/hardware-7735hs.json."
  },
  {
    "id": ":proj/sonzai-7735hs-contract-ts",
    "target": "tools/generated/sonzai-7735hs-contract.mts",
    "sourceClasses": [
      ":aiueos/DistributionProfile",
      ":aiueos/HardwareProfile",
      ":aiueos/OtehonOracle",
      ":aiueos/Lineage24VerificationSurface",
      ":aiueos/P5ReadinessGate"
    ],
    "deterministic": true,
    "lossDeclaration": [
      "TypeScript projection freezes ontology graph snapshots as read-only constants stamped with :cid/ontology; Data != Authority remains enforced by host verifiers."
    ],
    "meaning": "Deterministic TypeScript contract projection for the 10-Gate 7735HS + AOSP/LineageOS 24 suite."
  },
  {
    "id": ":proj/sonzai-architecture-md",
    "target": "docs/sonzai-aiueos-architecture.generated.md",
    "sourceClasses": [
      ":aiueos/DistributionProfile",
      ":aiueos/HardwareProfile",
      ":aiueos/OtehonOracle",
      ":aiueos/Lineage24VerificationSurface",
      ":aiueos/P5ReadinessGate"
    ],
    "deterministic": true,
    "lossDeclaration": [
      "Markdown design projection flattens S-form tree structures and IPLD tag-42 links into human-readable tables stamped with both :cid/ontology CIDs."
    ],
    "meaning": "Deterministic design document projection describing the OaC-driven 7735HS + AOSP/LineageOS 24 architecture."
  },
  {
    "id": ":proj/sonzai-oac-driven-tests",
    "target": "tools/generated/sonzai-oac-driven.test.mts",
    "sourceClasses": [
      ":aiueos/DistributionProfile",
      ":aiueos/HardwareProfile",
      ":aiueos/Lineage24VerificationSurface",
      ":aiueos/P5ReadinessGate",
      ":aiueos/AospCompatProfileAnchor"
    ],
    "deterministic": true,
    "lossDeclaration": [
      "Node test projection translates declarative OaC invariants into executable node:test assertions; tests verify parity and fail-closed ceilings without minting execution or physical-device authority."
    ],
    "meaning": "Deterministic automated test projection executed by node --test verifying SSOT parity and KOTOBA-296 invariants."
  }
] as const;
