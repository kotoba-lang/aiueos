# AIUEOS 7735HS P5 Physical Acceptance Handoff Runbook / 7735HS 実機 P5 受入ハンドオフ手順書

- **Scope / スコープ**: `codex:KOTOBA-1045`, `KOTOBA-1036`, `KOTOBA-1051`, `KOTOBA-1052`, `KOTOBA-296`, `AWAI-160`
- **Composite Readiness Evidence / 統合レディネス証跡**: [`docs/evidence/7735hs-p5-readiness-20261215.json`](./evidence/7735hs-p5-readiness-20261215.json)
- **Composite CIDv1 (`:cid/p5-7735hs-readiness-suite-receipt`)**: `bafyreifycryt6wfzfm5ek36nwgnzrlkw65mutpojaqp7u4lxhxak2bwbea`
- **DAG-CBOR SHA-256**: `b814713f58b92b3a456fcdb19b98ad56f75949bdc9041ffa71773dc0ad06c120` (`51,050` bytes)
- **Current Physical Status / 現在の実機状態 (`KOTOBA-296`)**: `physicalScorePct: 0` | `strictHardwareVerified: false` | `physicalAcceptanceClaimed: false` | `requiresOwnerPhysicalGate: true`

> **Anti-Conflation Notice / 非混同原則 (`KOTOBA-296` / `KOTOBA-1036`)**:
> Pre-hardware verification (QEMU/OVMF, Android 17 Cuttlefish `awai-vm-android`, crypto-sim, golden differential vectors, protocol verifiers, headless UI/Shell/WebView protocol contracts) **never** counts toward physical 7735HS acceptance (`physicalScorePct` MUST remain `0` until real AMD Ryzen 7 7735HS execution + independent third-party readback). Likewise, Gate G headless protocol contracts (`3/3`) **never** substitute for live interactive Cuttlefish/QEMU GUI rendering (`0/3`).
> 実機前検証（QEMU/OVMF・Cuttlefish・暗号検証・ゴールデンベクタ・プロトコル検証・ヘッドレス UI/Shell/WebView 契約検証）は実機受入スコアに一切算入されません。また Gate G のヘッドレス契約検証（`3/3`）はライブ対話型 Cuttlefish/QEMU GUI 描画（`0/3`）の代替とはならず、実機 AMD Ryzen 7 7735HS での実行および独立した第三者リードバック（`verifierId !== executorId`）完了まで `physicalScorePct: 0`・`strictHardwareVerified: false`・`requiresOwnerPhysicalGate: true` を維持します。

---

## 1. Verified Child Receipt CIDs / 検証済み子レシート CID 一覧

All 7 sub-gates (Gates A–G, 12 verified child receipts) are orchestrated programmatically by [`tools/run-7735hs-p5-readiness-suite.mts`](../tools/run-7735hs-p5-readiness-suite.mts) (Node 26 native `.mts`, zero `.sh`, zero `.mjs`).

| Gate | Role | Tool / Committed Artifact | CIDv1 (`bafyrei...`) | Evidence Level | `physicalScorePct` |
|---|---|---|---|---|---:|
| **Composite** | 7-Gate Readiness Suite | `docs/evidence/7735hs-p5-readiness-20261215.json` | `bafyreifycryt6wfzfm5ek36nwgnzrlkw65mutpojaqp7u4lxhxak2bwbea` | `pre-hardware-composite` | `0` |
| **Gate A** | P5 RAM-Live Manifest | `tools/build-7735hs-p5-manifest.mts` | `bafyreihccrcicvsb62oeupgoy3xb3xxx6ocucpo47hg5pgv3qvfthsuyem` | `design` | `0` |
| **Gate B (dry-run)** | Live QEMU/OVMF Dry-Run | `tools/run-7735hs-live-qemu.mts --dry-run` | `bafyreigcsql2n3fovfa6er7wljj244pqm3tfxs66thglxttugoitd3sdxe` | `qemu` | `0` |
| **Gate B (live)** | Live QEMU/OVMF Evidence | `docs/evidence/7735hs-live-qemu-20261215.json` | `bafyreidpu7m6qwq7zuhfytekow7bwprfrvn767of7fwohkh7zvwoonvnya` | `qemu` | `0` |
| **Gate C (dry-run)** | Secure Boot/AVB2 Dry-Run | `tools/verify-7735hs-secure-boot-avb.mts --dry-run` | `bafyreiewhhvcprm7vjwjhfg2uyylp36snefb7v7wougm2o77qq4a26e7xa` | `crypto-sim` | `0` |
| **Gate C (committed)** | Secure Boot/AVB2 Evidence | `docs/evidence/7735hs-secureboot-avb2-20261215.json` | `bafyreidvpzs3ffvbuf3bwavcddr5stxpho36n4xhizenjguqonn36lb53e` | `crypto-sim` | `0` |
| **Gate D** | AOSP Golden Oracle (6 families, 23 cases) | `tools/aosp-oracle-harness.mts --mode validate-only` | `bafyreie3m5n55xxgfvmfhy7aqfa7iir2kmm7ogz7mylbuq3gah37taygbq` | `cuttlefish-oracle` | `0` |
| **Gate E (qemu)** | P5 Accept QEMU Mimic | `tools/p5-7735hs-accept.mts --mode qemu-mimic --dry-run` | `bafyreiehpqxj6fvhuip6wk5t4uq7mtxlpr6dp6npwiqcni3wbod5f2gqmm` | `qemu` | `0` |
| **Gate E (diff)** | P5 Accept Cuttlefish Diff | `tools/p5-7735hs-accept.mts --mode cuttlefish-diff --dry-run` | `bafyreid7zpzfjklpcu5fxzbe37gbeicxq5txhtomtrqsnkkc54tk74woty` | `cuttlefish-oracle` | `0` |
| **Gate F (dry-run)** | LineageOS 24 Gap Verifiers (11 surfaces, 76 checks) | `tools/verify-lineageos24-gap-surfaces.mts --dry-run` | `bafyreid6onbt3u6jqhbz3e25sdtfzxn6q2alkbu5jbwxg53kfmxelpmph4` | `protocol-verifier` | `0` |
| **Gate F (committed)** | LineageOS 24 Gap Closure Evidence | `docs/evidence/7735hs-lineageos24-gap-closure-20261215.json` | `bafyreic4m6njsvj5q2tcl54gqg7ddc3avuizubuzh225od27k7zletw57a` | `protocol-verifier` | `0` |
| **Gate G (dry-run)** | UI/Shell/WebView Headless Contracts (3 surfaces, 32 checks) | `tools/verify-lineageos24-ui-shell-contracts.mts --dry-run` | `bafyreid2futgi4vvypw5325jsvtdfbufstdyxppfgi43i6no6udgftggi4` | `headless-protocol-contract` | `0` |
| **Gate G (committed)** | UI/Shell/WebView Headless Contracts Evidence | `docs/evidence/7735hs-ui-shell-contracts-20261215.json` | `bafyreiedvbe46yn4vblyukbhet2vz3e5hrjgkvu6kvsds2effcyn5xufru` | `headless-protocol-contract` | `0` |

**Canonical Source SHA-256 Bindings**:
- `distributions/7735hs-lineageos24/profile.json`: `a8e8e584f89ec4a14fac06e1b1551a9ce45c38354f688ccf68e1db46627093a1`
- `distributions/7735hs-lineageos24/hardware-7735hs.json`: `b0ef044f8443447f294c5c07b0d7fabdc6097e9caf1d75a7e1e031afeb112252`
- `docs/evidence/7735hs-live-qemu-20261215.json`: `0354d74c565120528333988cc2663f8226793458b46bc7f744a535e3a1b49da5`
- `docs/evidence/7735hs-secureboot-avb2-20261215.json`: `763d6bcf7ce44d4a148f997653613f6cf97b8711e129e06aa002a57d2035aee8`
- `docs/evidence/7735hs-lineageos24-gap-closure-20261215.json`: `fa59802f2d8491708cf8146df46656295a7fc030b4da7f0ffa265d78809299ff`
- `docs/evidence/7735hs-ui-shell-contracts-20261215.json`: `0f453d83bfe926316bc006ccb6115326821b06042990cbd91a6ce74871f7ed01`

---

## 2. 36-Surface LineageOS 24 Conformance Matrix / 36 サーフェス適合マトリクス

Zero score inflation (`physicalScorePct: 0` for all 36 surfaces; `network-awai/awai-os@913c6baa` is read-only Otehon oracle only, never runtime fallback):

| Category / 分類 | Count | Meaning / 意味 |
|---|---:|---|
| `implementedInOracleOrQemu` | **28 / 36** | Verified in golden differential oracle, live QEMU/OVMF, Secure Boot/AVB2/Green-Cross crypto-sim, or Gate F byte-level/structural/cryptographic protocol verifiers (`L0.1-L0.4`, `L1.1-L1.4`, `L2.1-L2.4`, `L3.1`, `L4.3`, `L5.1-L5.4`, `L6.1-L6.3`, `L7.1`, `L7.3`, `L8.1`, `L8.3-L8.4`, `L9.2-L9.3`). Still `0%` physical score. |
| `remainingPreHardwareEngineeringGap` | **3 / 36** | Honestly held in `remainingPreHardwareEngineeringGap` (`L7.2` Japanese IME & touchpad input, `L9.1` Awai Home Meiji shell, `L9.4` shared Browser/WebView 157 CSSOM/HTTPS/JS/dapp launch): **Gate G headless protocol contracts verified (`3/3`: `headlessProtocolContractVerified: true`, `gapVerifierChecksPassed: true`)**, while **live interactive Cuttlefish/QEMU GUI runtime remains unverified (`0/3`: `interactiveCuttlefishGuiVerified: false`)** — never promoted into `implementedInOracleOrQemu` without live interactive GUI rendering (`KOTOBA-296`). |
| `requiresPhysical7735hsOrThirdPartyReadback` | **5 / 36** | Strictly requires physical AMD Ryzen 7 7735HS silicon/peripherals & third-party readback (`L3.2` Yellow Carp 12-blob amdgpu, `L3.3` RDNA2 KMS/hotplug/audio, `L4.1` Realtek `r8169`, `L4.2` Wi-Fi/BT/Intel `igc`, `L8.2` ACPI suspend/resume & power). |

**Explicit Gate G Headless vs. Interactive GUI Distinction (`KOTOBA-296`)**:
- **Verified Headless Protocol Contracts (`3/3`)**: `L7.2` (`evdev`/HID/touchpad normalizer, bounded RFC 3629 UTF-8 editor, Japanese IME `preedit -> candidates -> convert -> commit/cancel` FSM + focus-steal refusal), `L9.1` (Awai Home `network.awai.home` Meiji launcher/dock/notification/settings 5-way capability grant intersection + spoof/ambient write refusal), `L9.4` (Browser/WebView 157 strict HTTPS-only, strict CSP parser, sandboxed file-picker explicit-grant jail, VP9/AV1/Opus header bounds, Green-Cross `egress-off` dApp launch + ADR-0093 zero Credential Card leakage).
- **Still-Unverified Interactive Cuttlefish/QEMU GUI Runtime (`0/3`)**: live graphical SurfaceFlinger/Wayland frame presentation, interactive pointer/IME window rendering, and live WebView 157 DOM/CSSOM/JS execution in a booted Cuttlefish GUI session remain `interactiveCuttlefishGuiVerified: false`.

---

## 3. Non-Destructive Physical Preflight Checks / 非破壊実機プリフライト確認

Perform these **read-only** checks on the physical reference machine (`7735hs-shipment-1`, **owner-gated only**) before writing any disk sectors or sealing a physical receipt. Never mutate `gad /` or run macOS GUI/Keychain/TCC checks (`ADR-0011`).

| # | Check ID | EN (Exact Expected Value) | JA (確認項目・フェイルクローズ条件) |
|---|---|---|---|
| 1 | `preflight-01-identity-cpuid` | Verify SMBIOS UUID `E17C4588-8669-66FC-1CAF-0C47A9609D20` and CPUID `AuthenticAMD`, Family `25` (`0x19`), Model `68` (`0x44`), `8C/16T`, `hypervisorPresent: false`. | SMBIOS UUID と CPUID を読取り専用で確認。ハイパーバイザビット立上りまたは不一致時は即拒否。 |
| 2 | `preflight-02-nvme-512e-gpt` | Confirm NVMe disk size `256,060,514,304` B, **512e** (`logicalSectorBytes: 512`, `physicalSectorBytes: 4096`), and exact 14-part A/B GPT (`diskGuid: DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D`). **Refuse 4Kn (`4096` B logical).** | NVMe 容量・**512e（論理 512 B）**・14 パーティション A/B GPT を確認。**4Kn ディスクはフェイルクローズ拒否。** |
| 3 | `preflight-03-uefi-secure-boot` | Confirm UEFI Secure Boot enabled with product keys `PK-v1`, `KEK-v1`, `db-v1`, `db-v2` enrolled (read-only EFI variable check). | UEFI Secure Boot 有効化および `PK-v1` / `KEK-v1` / `db-v1` / `db-v2` 登録を確認（秘密鍵は一切出力しない）。 |
| 4 | `preflight-04-yellow-carp-gpu` | Confirm `amdgpu` loaded all **12** `amdgpu/yellow_carp_*.bin` blobs (`linux-firmware` `20261019`, rev `a2dcb924f0897368b0b4f305cbf9808cdda90ce0`) for Radeon 680M. | Radeon 680M 用 Yellow Carp ファームウェア 12 個のロード完了を確認。1 つでも欠損時は拒否。 |
| 5 | `preflight-05-nic-and-greencross` | Confirm Ethernet NIC driver in `{r8169, e1000e, igc}`, Green-Cross default `egress: "off"`, and zero secrets / private keys (`ADR-0093`, `ADR-2608130100`). | 実機 NIC ドライバおよび Green-Cross `egress: "off"`・秘密鍵ゼロ露出（`ADR-0093`）を確認。 |
| 6 | `preflight-06-scorecard-and-third-party-readback` | Capture all **55** ChromeOS-grade Scorecard v1 rows (weight sum `100`, `device`/`release` evidence per row) and collect independent third-party readback (`verifierId !== executorId`). | 55 項目（重み合計 `100`）すべてに実機証跡を紐づけ、実行者と異なる第三者検証者のリードバックを取得。 |

---

## 4. Exact Verification & Physical Acceptance Commands / 検証・実機受入コマンド

### 4.1 Pre-Hardware Readiness Verification (Any Workstation / CI)

```text
# Verify committed composite readiness receipt and all child CIDs (exit 0)
node tools/run-7735hs-p5-readiness-suite.mts --verify docs/evidence/7735hs-p5-readiness-20261215.json

# Run full readiness suite dry-run across all 7 sub-gates (zero files written)
node tools/run-7735hs-p5-readiness-suite.mts --dry-run

# Verify individual committed evidence files and manifest
node tools/build-7735hs-p5-manifest.mts --dry-run
node tools/verify-7735hs-secure-boot-avb.mts --verify docs/evidence/7735hs-secureboot-avb2-20261215.json
node tools/verify-lineageos24-gap-surfaces.mts --verify docs/evidence/7735hs-lineageos24-gap-closure-20261215.json
node tools/verify-lineageos24-ui-shell-contracts.mts --verify docs/evidence/7735hs-ui-shell-contracts-20261215.json
node --test tools/*.test.mts
```

### 4.2 Owner Physical 7735HS Acceptance Run (`KOTOBA-1036`, Owner Gate Only)

Once the physical 7735HS receipt JSON (`physical-7735hs-receipt.json`) has been captured on the real 7735HS machine and attested by an independent third-party verifier:

```text
# 1. Compute the canonical physical evidence digest (for third-party verifier readback)
node -e '
import { readFileSync } from "node:fs";
import { computePhysicalEvidenceDigest } from "./tools/p5-7735hs-accept.mts";
const r = JSON.parse(readFileSync("./physical-7735hs-receipt.json", "utf8"));
console.log(computePhysicalEvidenceDigest(r.hardware, r.scorecard));
'

# 2. Verify physical 7735HS receipt and seal DAG-CBOR CIDv1 acceptance receipt
node tools/p5-7735hs-accept.mts \
  --mode physical-p5-verify \
  --receipt ./physical-7735hs-receipt.json \
  --out ./docs/evidence/7735hs-physical-p5-verified.json
```

---

## 5. Third-Party Readback Attestation Schema / 第三者リードバック署名スキーマ

`tools/p5-7735hs-accept.mts --mode physical-p5-verify` enforces the following fail-closed schema (`ERR_THIRD_PARTY_READBACK_MISSING`, `ERR_THIRD_PARTY_SELF_ATTESTATION`, `ERR_THIRD_PARTY_DIGEST_MISMATCH`):

```json
{
  "schema": "aiueos.physical-7735hs-receipt.v1",
  "evidenceLevel": "device",
  "targetKind": "physical-7735hs",
  "vmKind": "awai-vm-android",
  "noAospRuntimeFallback": true,
  "runtimeFallbackToLineageOs": false,
  "noLinuxVmPremise": true,
  "hardware": {
    "smbiosUuid": "E17C4588-8669-66FC-1CAF-0C47A9609D20",
    "cpuid": {
      "vendor": "AuthenticAMD",
      "family": 25,
      "model": 68,
      "cores": 8,
      "threads": 16,
      "hypervisorPresent": false
    },
    "storage": {
      "diskBytes": 256060514304,
      "logicalSectorBytes": 512,
      "physicalSectorBytes": 4096,
      "gpt": {
        "diskGuid": "DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D",
        "partitions": ["<all 14 exact GPT partitions from hardware-7735hs.json>"]
      }
    },
    "gpu": {
      "driver": "amdgpu",
      "loadedFirmwareBlobs": ["<all 12 amdgpu/yellow_carp_*.bin paths>"]
    },
    "network": { "nicDriver": "r8169" },
    "firmware": {
      "uefi": true,
      "secureBootEnabled": true,
      "enrolledKeys": ["PK-v1", "KEK-v1", "db-v1", "db-v2"]
    }
  },
  "scorecard": {
    "schema": "aiueos.chromeos-scorecard.v1",
    "rows": [
      {
        "id": "A1",
        "weight": 3,
        "status": "pass",
        "rowEvidenceLevel": "device",
        "evidenceRef": "cid:bafyrei..."
      }
    ]
  },
  "thirdPartyReadback": {
    "executorId": "<owner-or-operator-id>",
    "verifierId": "<independent-verifier-id-must-differ-from-executorId>",
    "verified": true,
    "verifiedAt": "2026-12-15T00:00:00Z",
    "receiptDigestSha256": "<64-hex SHA-256(DAG-CBOR({ hardware, scorecard }))>"
  }
}
```

**Fail-Closed Rules / フェイルクローズ要件**:
1. `evidenceLevel` MUST be `"device"` or `"release"` (never `"qemu"`, `"cuttlefish-oracle"`, or `"design"`).
2. `hardware.cpuid.hypervisorPresent` MUST be `false`.
3. `hardware.storage.logicalSectorBytes` MUST be `512` (`4Kn` rejected fail-closed).
4. `scorecard.rows` MUST contain all `55` canonical rows with weights summing strictly to `100`.
5. `thirdPartyReadback.verified === true`, `verifierId.trim().toLowerCase() !== executorId.trim().toLowerCase()`, and `receiptDigestSha256 === computePhysicalEvidenceDigest(hardware, scorecard)`.
6. Zero private keys, PEM blocks, or credential tokens anywhere in the receipt (`ADR-0093`).
