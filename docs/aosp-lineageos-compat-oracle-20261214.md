# AIUEOS AOSP / LineageOS 24.0 Differential Oracle Evidence (`2026-12-14`)

- **Linear Epic**: `KOTOBA-1045`
- **Track 5 (`framework/lineage`)**: `KOTOBA-1051`
- **Track 6 (`oracle/qa`)**: `KOTOBA-1052`
- **Verification Separation Charter**: `KOTOBA-296` (`unverified = unachieved`; host/QEMU/oracle observation is never counted as real-device or CTS/VTS pass)
- **Selfhost Boundary**: `AWAI-160` / [`AGENTS.md`](../AGENTS.md) / ADR-0026 D18 (Otehon is differential oracle only, never runtime fallback or release route)
- **Handan TOC Scope**: `codex:KOTOBA-1045`
- **Runtime**: Node.js `v26.0.0` (`--experimental-strip-types`, stdlib-only `.mts`, zero `.sh`, zero `.mjs`, zero external npm packages)

---

## 1. Deliverables & Profile Charter Binding

| Artifact | Purpose | Digest / Verification |
|---|---|---|
| [`distributions/aosp-compat/profile.kotoba`](../distributions/aosp-compat/profile.kotoba) | Pure Kotoba S-form distribution profile charter (pinned `network-awai/awai-os` LineageOS 24.0 commit `913c6baa`, `1,264` projects, Awai OS Meiji L8–L9 targets) | SHA-256: `a823b463fde926edb8899b7928fbf7a1f0b6af854a826645ab717452aabe4326` |
| [`distributions/aosp-compat/README.md`](../distributions/aosp-compat/README.md) | Distribution scope, non-fallback rule, `KOTOBA-296` boundary, and harness CLI usage | Static documentation |
| [`tools/aosp-oracle-harness.mts`](../tools/aosp-oracle-harness.mts) | Typed TypeScript differential oracle harness (`validate-only` / `validate-and-execute`, live `gad` Android 17 Cuttlefish probe, 6 golden vector families, strict DAG-CBOR CIDv1 receipt) | Executed & verified below |
| [`tools/aosp-oracle-harness.test.mts`](../tools/aosp-oracle-harness.test.mts) | `node:test` + `node:assert/strict` automated verification suite | `13/13` tests passed |

---

## 2. Canonical `:cid/compat-oracle-receipt` Digests

| Mode | `:cid/compat-oracle-receipt` (CIDv1 base32 `b...`) | DAG-CBOR SHA-256 | DAG-CBOR Bytes | Reproducible Across Runs |
|---|---|---|---|---|
| `--mode validate-only` (zero SSH probes) | `bafyreie3m5n55xxgfvmfhy7aqfa7iir2kmm7ogz7mylbuq3gah37taygbq` | `9b675bdedee62d5853e3e08141f4223a5319f71b3f66161a436601f7f983060c` | `6296` | Verified identical (`match=true`) |
| `--mode validate-and-execute` (live `gad` Cuttlefish probe) | `bafyreiblmmas7ylv2cbmlme2mw2z4sspa6cl2b2vro7noy2mtcekm6evm4` | `2b63012fe175d082c5b09a65b59e4a4f0784bd07558bbed7634c9888a6789567` | `6560` | Verified identical across back-to-back live runs |

---

## 3. Observed Live Bare-Metal `gad` Android OS VM (`Awai OS` Cuttlefish) State

Read-only SSH probe against `gad` (`100.82.98.110`, VM kind `awai-vm-android` — zero secrets, zero PII, zero device serial numbers recorded):

| Field | Observed Value |
|---|---|
| `sshReachable` | `true` |
| `kvmReady` (`/dev/kvm` RW) | `true` |
| `cuttlefishProcessesDetected` (`run_cvd` / `crosvm`) | `true` |
| `adbOnlineDeviceCount` | `1` |
| `cuttlefishOnline` | `true` |
| `oracleStatus` | `"online-observed"` |
| `devicePassCounted` (`KOTOBA-296`) | `false` |
| `ctsScoreCounted` (`KOTOBA-296`) | `false` |
| `ro.build.version.release` | `"17"` |
| `ro.build.version.sdk` | `"37"` |
| `ro.build.version.codename` | `"REL"` |
| `ro.product.cpu.abi` | `"x86_64"` |
| `ro.boot.avb_version` | `"1.4"` |
| `ro.boot.slot_suffix` | `"_b"` |
| `ro.hardware` | `"generic"` |
| `getenforce` | `"Enforcing"` |
| `service list \| wc -l` (`serviceListLines` / `serviceCount`) | `293` lines (`292` Binder services) |

---

## 4. Golden Differential Vector Results (`6/6` Families, `23/23` Cases Passed)

| # | Family ID | Positive & Negative Cases Verified | Result |
|---|---|---|---|
| 1 | `avb2-vbmeta-rollback` | `AVB0` valid monotonic rollback (`42 >= 41`), anti-downgrade refusal (`ERR_AVB_ROLLBACK_DOWNGRADE`), invalid magic refusal (`ERR_AVB_INVALID_MAGIC`) | `3/3` PASS |
| 2 | `ab-boot-control-slot-fallback` | Active slot selection (`_b`), fallback to `_a` when `tries_remaining == 0`, unbootable refusal (`ERR_NO_BOOTABLE_SLOT`) | `3/3` PASS |
| 3 | `gki-syscall-wx-and-cap-gate` | Non-W^X `mmap` admit, dual-ISA (`x86_64` + `aarch64`) `PROT_WRITE\|PROT_EXEC -> -EACCES`, missing capability `-> -EPERM`, disallowed syscall `-> -ENOSYS` | `5/5` PASS |
| 4 | `binder-selinux-grant-and-credential-cards` | Binder Parcel header + `SELinux ∩ kotoba.grant` admit, default-deny refusal (`ERR_GRANT_DEFAULT_DENY`), ADR-0093 key export refusal (`ERR_CREDENTIAL_CARD_KEY_EXPORT_FORBIDDEN`) | `3/3` PASS |
| 5 | `apk-signing-block-v2-framing` | `"APK Sig Block 42"` + v2 scheme `0x7109871a` admit, bad magic (`ERR_APK_SIG_BLOCK_INVALID_MAGIC`), size header mismatch (`ERR_APK_SIG_BLOCK_SIZE_MISMATCH`), payload tamper (`ERR_APK_SIG_BLOCK_DIGEST_MISMATCH`) | `4/4` PASS |
| 6 | `dex-header-and-adler32` | Valid `"dex\n035\0"`, `"dex\n039\0"`, `"dex\n041\0"` with Adler-32 + `file_size`, corrupt magic refusal (`ERR_DEX_INVALID_MAGIC`), corrupt Adler-32 refusal (`ERR_DEX_ADLER32_MISMATCH`) | `5/5` PASS |

---

## 5. Exact Observed Command Outputs

### 5.1 Automated Test Suite

Command:

```text
node --experimental-strip-types --test tools/aosp-oracle-harness.test.mts
```

Observed output (`exit 0`):

```text
✔ validate-only executes zero SSH probes and produces reproducible CIDv1 receipt across runs (5.797541ms)
✔ DAG-CBOR CIDv1 canonical key ordering is invariant to JS object key insertion order (0.167125ms)
✔ fail-closed negative CLI guards reject prohibited flags and unknown modes (0.355125ms)
✔ CLI subprocess rejects prohibited flags with non-zero exit and structured JSON error (623.575084ms)
✔ gad probe parser records offline-unverified when KVM is ready but no Cuttlefish is booted (0.2835ms)
✔ gad probe parser records online-observed with sanitized props and never counts as CTS/device pass (0.893458ms)
✔ Golden Vector Family 1: AVB 2.0 vbmeta positive and negative contracts (0.132917ms)
✔ Golden Vector Family 2: A/B boot_control selection and fallback when tries_remaining == 0 (0.096083ms)
✔ Golden Vector Family 3: Linux/GKI dual-ISA syscall W^X (-EACCES) and capability gating (0.114542ms)
✔ Golden Vector Family 4: Binder Parcel + SELinux->kotoba.grant default-deny & Credential Card refusal (0.140583ms)
✔ Golden Vector Family 5: APK Signing Block v2 framing validation and tamper refusal (0.152083ms)
✔ Golden Vector Family 6: DEX header (035/039/041), file_size, Adler-32 and corrupt magic refusal (0.14525ms)
✔ Full golden differential vector suite passes all 6 families (0.262458ms)
ℹ tests 13
ℹ suites 0
ℹ pass 13
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 781.248334
```

### 5.2 Live `validate-and-execute` Receipt Excerpt

Command:

```text
node --experimental-strip-types tools/aosp-oracle-harness.mts --mode validate-and-execute
```

Observed top-level receipt fields (`exit 0`):

```json
{
  "receiptCid": "bafyreiblmmas7ylv2cbmlme2mw2z4sspa6cl2b2vro7noy2mtcekm6evm4",
  "receiptCidType": ":cid/compat-oracle-receipt",
  "dagCborSha256": "2b63012fe175d082c5b09a65b59e4a4f0784bd07558bbed7634c9888a6789567",
  "dagCborByteLength": 6560,
  "payload": {
    "schema": "aiueos.compat-oracle-receipt.v1",
    "cidType": ":cid/compat-oracle-receipt",
    "epic": "KOTOBA-1045",
    "tracks": ["KOTOBA-1051", "KOTOBA-1052"],
    "verificationRule": "KOTOBA-296",
    "mode": "validate-and-execute",
    "vmKind": "awai-vm-android",
    "otehonBaseline": {
      "repository": "network-awai/awai-os",
      "lineageosVersion": "24.0",
      "androidVersion": "17",
      "commit": "913c6baa",
      "projectCount": 1264
    },
    "invariants": {
      "otehonRuntimeFallback": false,
      "linuxVmPremiseAllowed": false,
      "countQemuAsCts": false,
      "unverifiedEqualsUnachieved": true,
      "secretsIncluded": false
    },
    "gadOracle": {
      "hostAlias": "gad",
      "hostIp": "100.82.98.110",
      "vmKind": "awai-vm-android",
      "probeExecuted": true,
      "sshReachable": true,
      "kvmReady": true,
      "cuttlefishProcessesDetected": true,
      "adbOnlineDeviceCount": 1,
      "cuttlefishOnline": true,
      "oracleStatus": "online-observed",
      "devicePassCounted": false,
      "ctsScoreCounted": false,
      "props": {
        "release": "17",
        "sdk": "37",
        "codename": "REL",
        "cpuAbi": "x86_64",
        "avbVersion": "1.4",
        "slotSuffix": "_b",
        "hardware": "generic",
        "selinuxEnforce": "Enforcing",
        "serviceListLines": 293,
        "serviceCount": 292
      }
    },
    "goldenVectors": {
      "allPassed": true,
      "familyCount": 6,
      "caseCount": 23,
      "passedCaseCount": 23
    }
  }
}
```
