<!-- Generated from ontology/aiueos-7735hs-sonzai.kotoba (bafyreifmog2ymu2kfirhqyrdowztfql6tpktdq3rhhncmj7bihps2ouz5u) and ontology/aiueos-aosp-compat-sonzai.kotoba (bafyreicm4w564umdu5nadsmtb3mphcccycdbgumw4fpk7yy2lcosneyndi); DO NOT EDIT BY HAND. -->
# AIUEOS 7735HS x LineageOS 24 OaC-Driven Architecture (`kotoba/oac/v1` + `kotoba.sonzai/v1`)

> Generated deterministically by [`tools/sonzai-aiueos-codegen.mts`](../tools/sonzai-aiueos-codegen.mts). Do **not** edit by hand; regenerate via `node tools/sonzai-aiueos-codegen.mts --write` and verify drift-free parity with `node tools/sonzai-aiueos-codegen.mts --check`.

## 1. Canonical Pure S-Form Ontology Provenance (`:cid/ontology`)

| Module | File | DAG-CBOR Bytes | Ontology CID (`:cid/ontology`) | Schema |
|---|---|---:|---|---|
| `aiueos.7735hs.sonzai` | [`ontology/aiueos-7735hs-sonzai.kotoba`](../ontology/aiueos-7735hs-sonzai.kotoba) | 39284 | `bafyreifmog2ymu2kfirhqyrdowztfql6tpktdq3rhhncmj7bihps2ouz5u` | `kotoba/oac/v1` / `kotoba.sonzai/v1` |
| `aiueos.aosp.compat.sonzai` | [`ontology/aiueos-aosp-compat-sonzai.kotoba`](../ontology/aiueos-aosp-compat-sonzai.kotoba) | 70239 | `bafyreicm4w564umdu5nadsmtb3mphcccycdbgumw4fpk7yy2lcosneyndi` | `kotoba/oac/v1` / `kotoba.sonzai/v1` |

Generated Config Parity SHA-256:
- `distributions/7735hs-lineageos24/profile.json`: `a8e8e584f89ec4a14fac06e1b1551a9ce45c38354f688ccf68e1db46627093a1`
- `distributions/7735hs-lineageos24/hardware-7735hs.json`: `b0ef044f8443447f294c5c07b0d7fabdc6097e9caf1d75a7e1e031afeb112252`

---

## 2. Fail-Closed `KOTOBA-296`, `AWAI-160`, and `ADR-0011` Invariants

- **`physicalScorePct`**: `0` | **`physicalAcceptanceStatus`**: `unverified` | **`strictHardwareVerified`**: `false` | **`requiresOwnerPhysicalGate`**: `true`
- **Otehon Oracle (`AWAI-160` / `ADR-0026 D18`)**: `network-awai/awai-os` (LineageOS `24.0` / Android `17`, commit `913c6baa`, `1264` projects), `runtimeFallbackAllowed: false`, `noAospRuntimeFallback: true`, `noOtehonInReleaseRoute: true`
- **Android OS VM Only (`ADR-0011`)**: `vmKind: awai-vm-android` (`android-17-cuttlefish` on `bare-metal-kvm` `gad` `100.82.98.110`); retired `awai-vm-linux`, `lima-linux`
- **Reference Hardware**: `AMD Ryzen 7 7735HS` (`Rembrandt-R`), `AMD Radeon 680M` (`Yellow Carp`, `12` firmware blobs), `256060514304` B `512e` NVMe (`14` A/B GPT partitions, `reject4Kn: true`), NICs `r8169`, `e1000e`, `igc`, UEFI Secure Boot `PK-v1`, `KEK-v1`, `db-v1`, `db-v2`
- **Scorecard & Layers**: `10` Cuttlefish layers (`1000` bp) and `55` ChromeOS-grade Scorecard v1 rows (weight sum `100`)

---

## 3. 11-Gate P5 Readiness Suite Traceability Matrix (Gates A–K, 25 Child Receipts)

| Gate | Key | Action (`Data != Authority`) | Tool | Expected CID Type | Evidence Levels | Child Receipts | Sample Fail-Closed Codes |
|---|---|---|---|---|---|---|---|
| **Gate A** | `gateA_manifest` | `:action/run-gate-a` | `tools/build-7735hs-p5-manifest.mts` | `:cid/p5-7735hs-ram-live-manifest` | `design` | `manifest` | `ERR_SOURCE_HASH_TAMPER, ERR_MANIFEST_DIGEST_MISMATCH, ERR_DISK_SIZE_MISMATCH, ERR_GPT_LAYOUT_MISMATCH` |
| **Gate B** | `gateB_liveQemu` | `:action/run-gate-b` | `tools/run-7735hs-live-qemu.mts` | `:cid/p5-7735hs-live-qemu-ovmf-receipt` | `qemu` | `liveQemuDryRun, liveQemuCommitted` | `ERR_SECTOR_SIZE_NOT_512E, ERR_GPT_LAYOUT_INVALID, ERR_GPT_VERIFY_FAILED, ERR_QMP_PCI_TOPOLOGY_INCOMPLETE` |
| **Gate C** | `gateC_secureBootAvb2` | `:action/run-gate-c` | `tools/verify-7735hs-secure-boot-avb.mts` | `:cid/p5-7735hs-secureboot-avb2-receipt` | `crypto-sim` | `secureBootAvbDryRun, secureBootAvbCommitted` | `ERR_SB_UNTRUSTED_PK_ROOT, ERR_SB_UNTRUSTED_KEK_SIGNER, ERR_SB_UNTRUSTED_DB_SIGNER, ERR_SB_DBX_REVOKED` |
| **Gate D** | `gateD_aospOracleAndLineage24Matrix` | `:action/run-gate-d` | `tools/aosp-oracle-harness.mts` | `:cid/compat-oracle-receipt` | `cuttlefish-oracle` | `aospOracle` | `ERR_PROFILE_CHARTER_INVALID, ERR_AVB_ROLLBACK_DOWNGRADE, ERR_NO_BOOTABLE_SLOT, ERR_SYSCALL_WX_EACCES` |
| **Gate E** | `gateE_p5AcceptAndPhysicalHandoff` | `:action/run-gate-e` | `tools/p5-7735hs-accept.mts` | `:cid/p5-7735hs-acceptance-receipt` | `qemu, cuttlefish-oracle` | `p5AcceptQemuMimic, p5AcceptCuttlefishDiff` | `ERR_EVIDENCE_CONFLATION, ERR_SECTOR_SIZE_NOT_512E, ERR_THIRD_PARTY_READBACK_REQUIRED, ERR_THIRD_PARTY_SELF_ATTESTATION` |
| **Gate F** | `gateF_lineage24GapSurfaceVerifiers` | `:action/run-gate-f` | `tools/verify-lineageos24-gap-surfaces.mts` | `:cid/p5-7735hs-lineageos24-gap-closure-receipt` | `protocol-verifier` | `lineage24GapClosureDryRun, lineage24GapClosureCommitted` | `ERR_CPIO_BAD_MAGIC, ERR_APEX_BAD_SIGNATURE, ERR_APEX_VERSION_DOWNGRADE, ERR_AMS_ILLEGAL_TRANSITION` |
| **Gate G** | `gateG_uiShellHeadlessContracts` | `:action/run-gate-g` | `tools/verify-lineageos24-ui-shell-contracts.mts` | `:cid/p5-7735hs-ui-shell-contracts-receipt` | `headless-protocol-contract` | `uiShellContractsDryRun, uiShellContractsCommitted` | `ERR_ANTI_INFLATION_GUI_UNVERIFIED, ERR_EVDEV_INVALID_KEY_VALUE, ERR_UTF8_MALFORMED_SEQUENCE, ERR_BROWSER_HTTP_DOWNGRADE_FORBIDDEN` |
| **Gate H** | `gateH_cuttlefishInteractiveGui` | `:action/run-gate-h` | `tools/verify-cuttlefish-interactive-gui.mts` | `:cid/p5-7735hs-cuttlefish-gui-live-receipt` | `cuttlefish` | `cuttlefishGuiDryRun, cuttlefishGuiCommitted` | `ERR_FORBIDDEN_ADB_SERIAL, ERR_FORBIDDEN_PHYSICAL_HOST, ERR_CUTTLEFISH_DEVICE_MISMATCH, ERR_CUTTLEFISH_RELEASE_MISMATCH` |
| **Gate I** | `gateI_liveOvmfSecureBoot` | `:action/run-gate-i` | `tools/verify-live-ovmf-secureboot.mts` | `:cid/p5-7735hs-live-ovmf-secureboot-receipt` | `qemu` | `liveOvmfSecureBootDryRun, liveOvmfSecureBootCommitted` | `ERR_INVALID_PE32PLUS_IMAGE, ERR_POSITIVE_SIGNED_TRIAL_FAILED, ERR_NEGATIVE_TRIAL_EXECUTED_UNEXPECTEDLY, ERR_NEGATIVE_TRIAL_MISSING_REFUSAL_EVIDENCE` |
| **Gate J** | `gateJ_zygoteArtDexOracle` | `:action/run-gate-j` | `tools/verify-zygote-art-dex-oracle.mts` | `:cid/p5-7735hs-zygote-art-oracle-receipt` | `cuttlefish` | `zygoteArtOracleDryRun, zygoteArtOracleCommitted` | `ERR_ZYGOTE_TOPOLOGY_INVALID, ERR_ZYGOTE_CAPABILITY_ESCALATION, ERR_APP_PROCESS_ELF_INVALID, ERR_DALVIKVM_PARITY_MISMATCH` |
| **Gate K** | `gateK_ctsVtsDifferentialOracle` | `:action/run-gate-k` | `tools/verify-cts-vts-differential-oracle.mts` | `:cid/p5-7735hs-cts-vts-oracle-receipt` | `cuttlefish, kvm` | `ctsVtsOracleDryRun, ctsVtsOracleCommitted, ctsVtsWidenedCommitted, ctsVtsK4RerunCommitted, ctsVtsAiueosSubjectCommitted, ctsVtsK10CddCommitted, ctsVtsK11FrameworkMeijiCommitted` | `ERR_FORBIDDEN_ADB_SERIAL, ERR_CUTTLEFISH_DEVICE_MISMATCH, ERR_CUTTLEFISH_RELEASE_MISMATCH, ERR_SELINUX_NOT_ENFORCING` |

### 3.1 Non-Destructive Rule (1)/(8) Comet Q & Lab LAN Inventory Pre-Flight (Zero NVMe Writes)

| Pre-Flight ID | Action (`Data != Authority`) | Tool | Comet Q Target | Fail-Closed Status | Safety Invariants |
|---|---|---|---|---|---|
| `7735hs-cometq-inventory` | `:action/probe-7735hs-cometq-inventory` | `tools/probe-7735hs-cometq-inventory.mts` | `glkvm.local` (`192.168.1.34`) | `blocked-unverified-inventory` | `zeroNvmeWrites=true`, `zeroOsFlashing=true` |

---

## 4. 36-Surface LineageOS 24 / AOSP Verification Matrix (31 / 0 / 5)

- `implementedInOracleOrQemu`: **31**
- `remainingPreHardwareEngineeringGap`: **0**
- `requiresPhysical7735hsOrThirdPartyReadback`: **5**

| # | Surface ID | Layer | Category | Evidence Gates | Scorecard Rows | Physical Score % |
|---:|---|---|---|---|---|---:|
| 1 | `L0.1-uefi-secure-boot-keys` | `L0` | `implementedInOracleOrQemu` | `gateA_manifest, gateC_secureBootAvb2, gateI_liveOvmfSecureBoot` | `A1, G1, G5` | `0` |
| 2 | `L0.2-avb2-vbmeta-rollback` | `L0` | `implementedInOracleOrQemu` | `gateC_secureBootAvb2, gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `G1, H1` | `0` |
| 3 | `L0.3-ab-boot-control-slot-fallback` | `L0` | `implementedInOracleOrQemu` | `gateC_secureBootAvb2, gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `H1, H2, H3` | `0` |
| 4 | `L0.4-ram-live-initramfs-boot` | `L0` | `implementedInOracleOrQemu` | `gateB_liveQemu, gateF_lineage24GapSurfaceVerifiers, gateK_ctsVtsDifferentialOracle` | `A1, A3, A4, A5, H3` | `0` |
| 5 | `L1.1-gki-x86_64-syscall-abi` | `L1` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `A1, G2` | `0` |
| 6 | `L1.2-gki-aarch64-syscall-parity` | `L1` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix` | `G2` | `0` |
| 7 | `L1.3-wx-mmap-mprotect-eacces` | `L1` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix` | `G2` | `0` |
| 8 | `L1.4-capability-gate-eperm` | `L1` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix` | `G2, G4` | `0` |
| 9 | `L2.1-nvme-512e-sector-geometry` | `L2` | `implementedInOracleOrQemu` | `gateA_manifest, gateB_liveQemu, gateE_p5AcceptAndPhysicalHandoff` | `F1` | `0` |
| 10 | `L2.2-gpt-14-partition-ab-table` | `L2` | `implementedInOracleOrQemu` | `gateA_manifest, gateB_liveQemu, gateE_p5AcceptAndPhysicalHandoff` | `F1, A3, H1` | `0` |
| 11 | `L2.3-dm-verity-super-ro` | `L2` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers` | `F2, G1` | `0` |
| 12 | `L2.4-userdata-fscrypt-awai-wnfs` | `L2` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers, gateK_ctsVtsDifferentialOracle` | `F2, F5, G3, H4` | `0` |
| 13 | `L3.1-uefi-gop-preboot-framebuffer` | `L3` | `implementedInOracleOrQemu` | `gateB_liveQemu, gateE_p5AcceptAndPhysicalHandoff` | `A1` | `0` |
| 14 | `L3.2-yellow-carp-12-blobs-firmware` | `L3` | `requiresPhysical7735hsOrThirdPartyReadback` | `gateA_manifest, gateE_p5AcceptAndPhysicalHandoff` | `A1, A2` | `0` |
| 15 | `L3.3-rdna2-kms-drm-vulkan-output` | `L3` | `requiresPhysical7735hsOrThirdPartyReadback` | `gateA_manifest, gateE_p5AcceptAndPhysicalHandoff` | `A2, I3, I4` | `0` |
| 16 | `L4.1-realtek-r8169-physical-nic` | `L4` | `requiresPhysical7735hsOrThirdPartyReadback` | `gateA_manifest, gateE_p5AcceptAndPhysicalHandoff` | `F4, C9` | `0` |
| 17 | `L4.2-intel-e1000e-igc-nic` | `L4` | `requiresPhysical7735hsOrThirdPartyReadback` | `gateA_manifest, gateB_liveQemu, gateE_p5AcceptAndPhysicalHandoff` | `F3, F4, F6` | `0` |
| 18 | `L4.3-green-cross-default-egress-off` | `L4` | `implementedInOracleOrQemu` | `gateB_liveQemu, gateC_secureBootAvb2, gateK_ctsVtsDifferentialOracle` | `E2, G4` | `0` |
| 19 | `L5.1-binder-parcel-ipc-framing` | `L5` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `G2` | `0` |
| 20 | `L5.2-selinux-enforcing-baseline` | `L5` | `implementedInOracleOrQemu` | `gateC_secureBootAvb2, gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `G2, G4` | `0` |
| 21 | `L5.3-kotoba-grant-default-deny` | `L5` | `implementedInOracleOrQemu` | `gateC_secureBootAvb2, gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `G4, D7` | `0` |
| 22 | `L5.4-credential-cards-keystore` | `L5` | `implementedInOracleOrQemu` | `gateC_secureBootAvb2, gateD_aospOracleAndLineage24Matrix, gateK_ctsVtsDifferentialOracle` | `B1, B2, B3, G5` | `0` |
| 23 | `L6.1-apk-sig-block-v2-framing` | `L6` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix, gateJ_zygoteArtDexOracle, gateK_ctsVtsDifferentialOracle` | `G1` | `0` |
| 24 | `L6.2-dex-035-039-041-adler32` | `L6` | `implementedInOracleOrQemu` | `gateD_aospOracleAndLineage24Matrix, gateJ_zygoteArtDexOracle, gateK_ctsVtsDifferentialOracle` | `G1, G2` | `0` |
| 25 | `L6.3-art-kotoba-isolation-boundary` | `L6` | `implementedInOracleOrQemu` | `gateA_manifest, gateD_aospOracleAndLineage24Matrix, gateF_lineage24GapSurfaceVerifiers, gateJ_zygoteArtDexOracle, gateK_ctsVtsDifferentialOracle` | `G2, E7` | `0` |
| 26 | `L7.1-surfaceflinger-wayland-hwc` | `L7` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers, gateK_ctsVtsDifferentialOracle` | `C2, C3, C4, C5, C10` | `0` |
| 27 | `L7.2-input-kbd-pointer-ime-jp` | `L7` | `implementedInOracleOrQemu` | `gateA_manifest, gateG_uiShellHeadlessContracts, gateH_cuttlefishInteractiveGui` | `D1, D2, D3, D4, D5, D6` | `0` |
| 28 | `L7.3-clipboard-dnd-a11y-scaling` | `L7` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers` | `D7, D8, I5, I6, I7, I8` | `0` |
| 29 | `L8.1-ams-wms-window-lifecycle` | `L8` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers, gateK_ctsVtsDifferentialOracle` | `C1, C2, C3, C4, C5, C7` | `0` |
| 30 | `L8.2-pms-ims-power-connectivity` | `L8` | `requiresPhysical7735hsOrThirdPartyReadback` | `gateA_manifest, gateE_p5AcceptAndPhysicalHandoff, gateK_ctsVtsDifferentialOracle` | `C8, C9, I1, I2` | `0` |
| 31 | `L8.3-lineage-sdk-trust-privacy` | `L8` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers` | `G4, C7, C8` | `0` |
| 32 | `L8.4-seedvault-lineage-updater` | `L8` | `implementedInOracleOrQemu` | `gateA_manifest, gateC_secureBootAvb2, gateF_lineage24GapSurfaceVerifiers` | `H1, H2, H4` | `0` |
| 33 | `L9.1-awai-home-meiji-shell` | `L9` | `implementedInOracleOrQemu` | `gateA_manifest, gateG_uiShellHeadlessContracts, gateH_cuttlefishInteractiveGui` | `C1, C7, C8, C9, C10` | `0` |
| 34 | `L9.2-itonami-store-signed-cid` | `L9` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers` | `G1, E7` | `0` |
| 35 | `L9.3-manimani-bots-workspace` | `L9` | `implementedInOracleOrQemu` | `gateA_manifest, gateF_lineage24GapSurfaceVerifiers` | `E7, C1, B1` | `0` |
| 36 | `L9.4-browser-cssom-dapp-launch` | `L9` | `implementedInOracleOrQemu` | `gateA_manifest, gateG_uiShellHeadlessContracts, gateH_cuttlefishInteractiveGui, gateK_ctsVtsDifferentialOracle` | `E1, E2, E3, E4, E5, E6, E7` | `0` |

---

## 5. Declared Projections & Loss Declarations

| Projection | Target | Loss Declaration |
|---|---|---|
| `:proj/distribution-profile-json` | `distributions/7735hs-lineageos24/profile.json` | JSON projection omits Kotoba keyword/symbol tags, n-ary relation roles, and IPLD DAG-CBOR ontology structure while preserving 100% byte-identical profile JSON. |
| `:proj/hardware-7735hs-json` | `distributions/7735hs-lineageos24/hardware-7735hs.json` | JSON projection omits Kotoba keyword/symbol tags and physical-gate ontology invariants while preserving 100% byte-identical hardware-7735hs JSON. |
| `:proj/sonzai-7735hs-contract-ts` | `tools/generated/sonzai-7735hs-contract.mts` | TypeScript projection freezes ontology graph snapshots as read-only constants stamped with :cid/ontology; Data != Authority remains enforced by host verifiers. |
| `:proj/sonzai-architecture-md` | `docs/sonzai-aiueos-architecture.generated.md` | Markdown design projection flattens S-form tree structures and IPLD tag-42 links into human-readable tables stamped with both :cid/ontology CIDs. |
| `:proj/sonzai-oac-driven-tests` | `tools/generated/sonzai-oac-driven.test.mts` | Node test projection translates declarative OaC invariants into executable node:test assertions; tests verify parity and fail-closed ceilings without minting execution or physical-device authority. |

---

## 6. Verification Commands

```text
node tools/sonzai-aiueos-codegen.mts --check
node --test tools/*.test.mts tools/generated/*.test.mts
node tools/run-7735hs-p5-readiness-suite.mts --verify docs/evidence/7735hs-p5-readiness-20261216.json
node tools/verify-cts-vts-differential-oracle.mts --verify docs/evidence/7735hs-cts-vts-oracle-20261216.json
node tools/verify-cts-vts-widened-domains.mts --verify docs/evidence/7735hs-cts-vts-widened-20261229.json
node tools/verify-cts-vts-k4-green-cross-rerun.mts --verify docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json
node tools/verify-cts-vts-k10-cdd-platform.mts --verify docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json
node tools/verify-cts-vts-k11-framework-meiji.mts --verify docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json
node tools/probe-7735hs-cometq-inventory.mts --verify docs/evidence/7735hs-cometq-inventory-20261229.json
```
