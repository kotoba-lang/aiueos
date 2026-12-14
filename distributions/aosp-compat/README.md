# `aosp-compat` — AIUEOS AOSP / LineageOS 24.0 Compatibility Distribution Profile

This directory defines the static distribution charter for the **AIUEOS AOSP / LineageOS 24.0 compatibility programme** (`KOTOBA-1045`), covering:

- **Track 5 (`KOTOBA-1051`, `framework/lineage`)**: Layers L8–L9 compatibility targets — `SystemServer` (`AMS`, `WMS`, `PMS`, `IMS`, `PowerManagerService`, `ConnectivityService`), `SurfaceFlinger`/Wayland-HWC composition, LineageOS 24.0 extensions (`lineage-sdk`, Trust / Privacy Guard, Seedvault, Updater), and **Awai OS Meiji** surface integration:
  - **Awai Home** (`network.awai.home`)
  - **Itonami Store** (`network.awai.store`)
  - **Manimani Bots** (`network.itonami.app`)
  - **Awai FS** (WNFS)
  - **Green-Cross Security** (`ADR-2608130100`: fail-closed, egress off by default, zero silent unreviewed fallback)
  - **Credential Cards** (`ADR-0093`: host/VM keystore only, zero raw key export)
- **Track 6 (`KOTOBA-1052`, `oracle/qa`)**: Differential oracle and deterministic contract verification against the pinned Awai OS Otehon baseline.

The canonical machine-readable charter lives in [`profile.kotoba`](./profile.kotoba) as pure Kotoba S-form (no EDN tags, no reader macros, no host interop).

## Pinned Otehon Baseline

- **Repository**: `network-awai/awai-os`
- **LineageOS / Android Baseline**: LineageOS `24.0` (Android `17`), pinned manifest commit `913c6baa` (`1,264` projects)
- **Oracle VM Execution Plane**: **Android OS VM (`awai-vm-android`) only** — Awai OS Android 17 Cuttlefish on bare-metal KVM node `gad` (`100.82.98.110`), with reference targets `lineage_virtio_x86_64`, `lineage_Generic_x86_64_awai_ab`, and `lamu`.
- Retired Linux guest VM premises (`awai-vm-linux` / Lima Linux) are explicitly forbidden.

## Strict Otehon Non-Fallback Rule

Per [`AGENTS.md`](../../AGENTS.md), owner decision `AWAI-160`, and `network-awai/network-awai-apex` ADR-0026 D18:

1. AIUEOS remains a **Kotoba / Amu selfhost-only** OS; its build, packaging, and runtime never embed or execute AOSP/LineageOS or `.cljc` Otehon binaries.
2. `network-awai/awai-os` (LineageOS 24.0 / Android 17 Cuttlefish) is used **solely as a behavioral differential oracle (Otehon)**.
3. Otehon **never enters an AIUEOS release route** and **never acts as a runtime fallback**.

## `KOTOBA-296` Verification Separation

This profile enforces the `KOTOBA-296` scoring and evidence boundary:

- **Unverified = unachieved**: If `gad` is unreachable or no Android 17 Cuttlefish instance is booted, the oracle records `cuttlefishOnline: false` and `oracleStatus: "offline-unverified"` and **never** counts it as a device pass.
- **No QEMU / host conflation**: Host golden-vector passes or QEMU/OVMF runs are never counted toward real-device or CTS/VTS compliance scores (`--count-qemu-as-cts` is rejected fail-closed).
- **Mandatory typed receipt**: Every verification run emits a deterministic SHA-256 + strict DAG-CBOR `:cid/compat-oracle-receipt` (CIDv1 base32 `b...`) containing zero secrets and zero PII.

## Executing the Differential Oracle Harness

The harness is implemented in pure typed TypeScript ([`tools/aosp-oracle-harness.mts`](../../tools/aosp-oracle-harness.mts)) using only Node.js built-in modules (zero `.sh`, zero `.mjs`, zero external npm packages).

```text
# 1. Pure dry-run validation (no SSH or external probes):
node --experimental-strip-types tools/aosp-oracle-harness.mts --mode validate-only

# 2. Live read-only gad Cuttlefish probe + golden differential vectors + CIDv1 receipt:
node --experimental-strip-types tools/aosp-oracle-harness.mts --mode validate-and-execute

# 3. Skip live gad probe explicitly (records skipped-unverified, never counts as online):
node --experimental-strip-types tools/aosp-oracle-harness.mts --mode validate-and-execute --gad-probe skip

# 4. Write canonical JSON receipt to a file:
node --experimental-strip-types tools/aosp-oracle-harness.mts --mode validate-and-execute --out /tmp/receipt.json

# 5. Run the automated test suite:
node --experimental-strip-types --test tools/aosp-oracle-harness.test.mts
```

### Fail-Closed Negative CLI Guards

The harness exits non-zero with explicit machine-readable error codes on prohibited invocations:

| Flag / Condition | Error Code | Reason |
|---|---|---|
| Unknown `--mode` | `ERR_UNKNOWN_MODE` | Only `validate-only` and `validate-and-execute` are permitted |
| `--vm-kind awai-vm-linux` or `--linux-vm` | `ERR_RETIRED_LINUX_VM_PREMISE` | Only Android OS VM (`awai-vm-android`) is valid |
| `--allow-otehon-fallback` | `ERR_OTEHON_RUNTIME_FALLBACK` | Otehon may never serve as a runtime fallback (`AGENTS.md` / ADR-0026 D18) |
| `--count-qemu-as-cts` | `ERR_QEMU_CONFLATED_WITH_CTS` | Enforces `KOTOBA-296` separation between host/QEMU and CTS/device scores |
| `--no-receipt` | `ERR_RECEIPT_REQUIRED` | Every run must produce a `:cid/compat-oracle-receipt` |
