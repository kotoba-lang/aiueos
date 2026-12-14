# `7735hs-lineageos24` — AIUEOS 7735HS × LineageOS 24 Distribution Profile

This directory defines the machine-readable physical reference distribution profile and P5 acceptance contract for **AIUEOS on AMD Ryzen 7 7735HS (`x86_64`)** paired with **LineageOS 24 (`network-awai/awai-os`)** as a **read-only Otehon differential oracle**.

- **Linear Tracking**: `KOTOBA-1045`, `KOTOBA-1036`, `KOTOBA-1051`, `KOTOBA-1052`, `KOTOBA-296`
- **Handan TOC Scope**: `codex:KOTOBA-1045`
- **Canonical Files**:
  - [`profile.json`](./profile.json) — Distribution metadata, Otehon non-fallback invariants, 10-layer Cuttlefish differential surface catalog (`1,000` bp), and the canonical 55-row ChromeOS-grade Scorecard v1 (weights sum strictly to `100`).
  - [`hardware-7735hs.json`](./hardware-7735hs.json) — Exact AMD Ryzen 7 7735HS physical reference machine specification, 12-blob Radeon 680M Yellow Carp firmware manifest, 14-partition 512e NVMe A/B GPT, NIC drivers, and UEFI Secure Boot key hierarchy.
  - [`tools/p5-7735hs-accept.mts`](../../tools/p5-7735hs-accept.mts) — Zero-`.sh`, zero-`.mjs` typed Node TypeScript acceptance & differential oracle verification harness.

> **Status Notice (`KOTOBA-296` / `KOTOBA-1036`)**: Physical 7735HS acceptance (`KOTOBA-1036`) is currently **unverified (`physicalScorePct: 0`)**. This profile and harness establish the deterministic verification contract ready for the owner/third-party physical 7735HS run; they do **not** claim physical acceptance is complete.

---

## 1. Confirmed Physical Reference Machine (`hardware-7735hs.json`)

| Subsystem | Confirmed Specification |
|---|---|
| **CPU** | AMD Ryzen 7 7735HS (`x86_64`, Rembrandt-R, Zen 3+, 8C/16T, CPUID Family `0x19` / Model `0x44`, `AuthenticAMD`) |
| **GPU** | AMD Radeon 680M (Yellow Carp, RDNA2, 12 CU) — 12 pinned `amdgpu/yellow_carp_*.bin` firmware blobs (`linux-firmware` `20261019`, rev `a2dcb924f0897368b0b4f305cbf9808cdda90ce0`) |
| **NVMe Storage** | 256 GB (`256,060,514,304 B`) **512e** (`logicalSectorBytes: 512`, `physicalSectorBytes: 4096`; **4Kn disks are refused fail-closed**) |
| **GPT Layout** | 14-partition A/B GPT (`EFI`, `super`, `misc`, `persist`, `awai_ab_metadata`, `firmware`, `vendor_boot_a`, `vendor_boot_b`, `boot_a`, `boot_b`, `vbmeta_a`, `vbmeta_b`, `userdata`, `awai_boot_state`) |
| **Networking** | Realtek `r8169` (primary physical GbE) + Intel `e1000e` / `igc` (`e1000e` in QEMU mimic) |
| **Firmware / Secure Boot** | UEFI Secure Boot with product key chain `PK-v1`, `KEK-v1`, `db-v1`, `db-v2` + UEFI GOP pre-boot display |

### Radeon 680M (Yellow Carp) 12-Blob Firmware Manifest

1. `amdgpu/yellow_carp_asd.bin`
2. `amdgpu/yellow_carp_ce.bin`
3. `amdgpu/yellow_carp_dmcub.bin`
4. `amdgpu/yellow_carp_me.bin`
5. `amdgpu/yellow_carp_mec.bin`
6. `amdgpu/yellow_carp_mec2.bin`
7. `amdgpu/yellow_carp_pfp.bin`
8. `amdgpu/yellow_carp_rlc.bin`
9. `amdgpu/yellow_carp_sdma.bin`
10. `amdgpu/yellow_carp_ta.bin`
11. `amdgpu/yellow_carp_toc.bin`
12. `amdgpu/yellow_carp_vcn.bin`

---

## 2. Strict Otehon Non-Fallback & Android VM-Only Invariants

Per [`AGENTS.md`](../../AGENTS.md), owner decision `AWAI-160`, `network-awai/network-awai-apex` ADR-0026 D18, and `ADR-0011`:

- **`noAospRuntimeFallback: true` / `runtimeFallbackToLineageOs: false`**: LineageOS 24 (`network-awai/awai-os`, pinned commit `913c6baa`, `1,264` projects) is a **read-only differential oracle (Otehon)** only. AIUEOS stays Kotoba / Amu selfhost-only and never falls back to AOSP/LineageOS at runtime or in any release route.
- **`noLinuxVmPremise: true`**: Oracle VM execution assumes **Android OS VM (`awai-vm-android` / Android 17 Cuttlefish on bare-metal KVM `gad`) only**. Retired Linux guest VM premises (`awai-vm-linux`, `lima-linux`) are rejected fail-closed.
- **`KOTOBA-296` Anti-Conflation**:
  - QEMU mimic (`--mode qemu-mimic`) always emits `evidenceLevel: "qemu"` and `physicalScorePct: 0`.
  - Cuttlefish differential comparison (`--mode cuttlefish-diff`) always emits `evidenceLevel: "cuttlefish-oracle"` and `physicalScorePct: 0`.
  - Passing a `qemu` or `cuttlefish` receipt into `--mode physical-p5-verify` is rejected fail-closed (`ERR_EVIDENCE_CONFLATION`).
  - Physical P5 verification requires exact 7735HS CPUID/SMBIOS UUID, `512e` logical sectors (`512` B), exact 14-partition A/B GPT match, all 55 ChromeOS-grade Scorecard v1 rows with weights summing strictly to `100`, and independent third-party readback attestation (`verifierId !== executorId`) with verified digest.

---

## 3. Running the Acceptance & Differential Oracle Harness

All verification runs use pure Node native TypeScript (`.mts`), zero `.sh`, and zero `.mjs`:

```text
# 1. QEMU q35 + OVMF + NVMe(512e) + e1000e + GOP mimic dry-run (always outputs evidenceLevel: "qemu", physicalScorePct: 0)
node tools/p5-7735hs-accept.mts --mode qemu-mimic --dry-run

# 2. LineageOS 24 / Android 17 Cuttlefish (awai-vm-android) differential oracle baseline dry-run
node tools/p5-7735hs-accept.mts --mode cuttlefish-diff --dry-run

# 3. Physical 7735HS P5 hardware receipt verification (requires real physical receipt + third-party readback)
node tools/p5-7735hs-accept.mts --mode physical-p5-verify --receipt /path/to/physical-7735hs-receipt.json

# 4. Run full positive + fail-closed negative test suite
node --test tools/p5-7735hs-accept.test.mts
```
