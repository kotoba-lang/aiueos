# AIUEOS 7735HS P5 Physical Acceptance Handoff Runbook / 7735HS 実機 P5 受入ハンドオフ手順書

- **Scope / スコープ**: `codex:KOTOBA-1045`, `KOTOBA-1050`, `KOTOBA-1036`, `KOTOBA-1051`, `KOTOBA-1052`, `KOTOBA-296`, `AWAI-160`
- **Composite Readiness Evidence / 統合レディネス証跡**: [`docs/evidence/7735hs-p5-readiness-20261216.json`](./evidence/7735hs-p5-readiness-20261216.json)
- **Composite CIDv1 (`:cid/p5-7735hs-readiness-suite-receipt`)**: `bafyreigtyx4xyt4vl4nfqvexus2lk7fvmnpev2ajvaoef44353due3mzom`
- **DAG-CBOR SHA-256**: `d3c5f97c4f955f1a585497a4b4b57cb5635e4ae809a81c42f39beec7426d9973` (`71,400` bytes DAG-CBOR; file SHA-256 `23b824b8ec146974a15fea6a7ce2b0b527210c96b171b8f92778579d7a16d6ee`, `97,209` bytes)
- **Current Physical Status / 現在の実機状態 (`KOTOBA-296`)**: `physicalScorePct: 0` | `strictHardwareVerified: false` | `physicalAcceptanceClaimed: false` | `requiresOwnerPhysicalGate: true` | **Comet Q Pre-Flight (`KOTOBA-1036` Rule 1/8)**: `admissibleForPhysicalFlash: false` (`blocked-unverified-inventory`)

> **Anti-Conflation Notice / 非混同原則 (`KOTOBA-296` / `KOTOBA-1036`)**:
> Pre-hardware verification (QEMU/OVMF, live EDK2 OVMF UEFI Secure Boot on `gad` KVM, Android 17 Cuttlefish `awai-vm-android` interactive GUI, live Zygote64 / ART `dalvikvm64` / DEX `035` / APK v2+v3 differential oracle, live read-only CTS/VTS subset differential oracle, non-destructive Rule (1)/(8) Comet Q inventory pre-flight, crypto-sim, golden differential vectors, protocol verifiers, headless UI/Shell/WebView protocol contracts) **never** counts toward physical 7735HS acceptance (`physicalScorePct` MUST remain `0` until real AMD Ryzen 7 7735HS execution + independent third-party readback). Gates H, J, and K plus the non-destructive Comet Q Rule (1)/(8) pre-flight deepen pre-hardware parity within `implementedInOracleOrQemu` (**31 / 0 / 5**) with zero OS flashing, zero NVMe writes, and zero physical score inflation.
> 実機前検証（QEMU/OVMF・`gad` KVM ライブ EDK2 OVMF UEFI Secure Boot・Android 17 Cuttlefish 対話型 GUI・Zygote64 / ART `dalvikvm64` / DEX `035` / APK v2+v3 差分オラクル・ライブ読み取り専用 CTS/VTS サブセット差分オラクル・非破壊 Rule (1)/(8) Comet Q インベントリプリフライト・暗号検証・ゴールデンベクタ・プロトコル検証・ヘッドレス UI/Shell/WebView 契約検証）は実機受入スコアに一切算入されません。Gate H（`3/3`）・Gate J・Gate K および非破壊 Comet Q プリフライト（`blocked-unverified-inventory`）を含め適合内訳は **31 / 0 / 5** であり、OS フラッシュゼロ・NVMe 書込ゼロ・実機 AMD Ryzen 7 7735HS での実行および独立した第三者リードバック（`verifierId !== executorId`）完了まで `physicalScorePct: 0`・`strictHardwareVerified: false`・`requiresOwnerPhysicalGate: true` を維持します。

---

## 1. Verified Child Receipt CIDs / 検証済み子レシート CID 一覧

All 11 sub-gates (Gates A–K, 25 verified child receipts) plus the non-destructive Rule (1)/(8) Comet Q inventory pre-flight are orchestrated programmatically by [`tools/run-7735hs-p5-readiness-suite.mts`](../tools/run-7735hs-p5-readiness-suite.mts) and [`tools/probe-7735hs-cometq-inventory.mts`](../tools/probe-7735hs-cometq-inventory.mts) (Node 26 native `.mts`, zero `.sh`, zero `.mjs`).

| Gate | Role | Tool / Committed Artifact | CIDv1 (`bafyrei...`) | Evidence Level | `physicalScorePct` |
|---|---|---|---|---|---:|
| **Composite** | 11-Gate Readiness Suite | `docs/evidence/7735hs-p5-readiness-20261216.json` | `bafyreigtyx4xyt4vl4nfqvexus2lk7fvmnpev2ajvaoef44353due3mzom` | `pre-hardware-composite` | `0` |
| **Gate A** | P5 RAM-Live Manifest | `tools/build-7735hs-p5-manifest.mts` | `bafyreihccrcicvsb62oeupgoy3xb3xxx6ocucpo47hg5pgv3qvfthsuyem` | `design` | `0` |
| **Gate B (dry-run)** | Live QEMU/OVMF Dry-Run | `tools/run-7735hs-live-qemu.mts --dry-run` | `bafyreigcsql2n3fovfa6er7wljj244pqm3tfxs66thglxttugoitd3sdxe` | `qemu` | `0` |
| **Gate B (live)** | Live QEMU/OVMF Evidence | `docs/evidence/7735hs-live-qemu-20261215.json` | `bafyreidpu7m6qwq7zuhfytekow7bwprfrvn767of7fwohkh7zvwoonvnya` | `qemu` | `0` |
| **Gate C (dry-run)** | Secure Boot/AVB2 Dry-Run | `tools/verify-7735hs-secure-boot-avb.mts --dry-run` | `bafyreic3uqjj43rzpnija6tlezcvpbxj6ughktymynk3zy725r54jagfsq` | `crypto-sim` | `0` |
| **Gate C (refresh, 2027-01-03)** | SecureBoot/AVB2/A-B software-KVM refresh (`kotoba` `10d50297`, pinned Amu `e3e1efb1`): links unchanged 20261215 crypto-sim baseline (`28/28`) with UEFI AVB2/AB (#1550), real `.high_bss` `0x400000..0x600000` (#1557/#1559), and Ring-0 `os-avb2-ab-kvm` (#1571: `89` KVM checks incl. `4` NIST FIPS 180-4 SHA-256 KATs, `32/32` mutants killed; `3/3` unit tests re-run on `gad`). Trust anchor, NVMe writeback & physical 7735HS remain fail-closed (`physicalScorePct=0`, `strictHardwareVerified=false`, `hardwareGateScore=0`, `hardwareDrivers=15`) | `docs/evidence/7735hs-secureboot-avb2-20270103.json` | `bafyreiepg5tzjsxfey2xzumxhulbyz5aq77hrs76k7rk23ksgu446cwgv4` | `kvm-software-and-crypto-sim` | `0` |
| **Gate C (committed)** | Secure Boot/AVB2 Evidence | `docs/evidence/7735hs-secureboot-avb2-20261215.json` | `bafyreidvpzs3ffvbuf3bwavcddr5stxpho36n4xhizenjguqonn36lb53e` | `crypto-sim` | `0` |
| **Gate D** | AOSP Golden Oracle (6 families, 23 cases) | `tools/aosp-oracle-harness.mts --mode validate-only` | `bafyreie3m5n55xxgfvmfhy7aqfa7iir2kmm7ogz7mylbuq3gah37taygbq` | `cuttlefish-oracle` | `0` |
| **Gate E (qemu)** | P5 Accept QEMU Mimic | `tools/p5-7735hs-accept.mts --mode qemu-mimic --dry-run` | `bafyreiehpqxj6fvhuip6wk5t4uq7mtxlpr6dp6npwiqcni3wbod5f2gqmm` | `qemu` | `0` |
| **Gate E (diff)** | P5 Accept Cuttlefish Diff | `tools/p5-7735hs-accept.mts --mode cuttlefish-diff --dry-run` | `bafyreid7zpzfjklpcu5fxzbe37gbeicxq5txhtomtrqsnkkc54tk74woty` | `cuttlefish-oracle` | `0` |
| **Gate F (dry-run)** | LineageOS 24 Gap Verifiers (11 surfaces, 76 checks) | `tools/verify-lineageos24-gap-surfaces.mts --dry-run` | `bafyreid6onbt3u6jqhbz3e25sdtfzxn6q2alkbu5jbwxg53kfmxelpmph4` | `protocol-verifier` | `0` |
| **Gate F (committed)** | LineageOS 24 Gap Closure Evidence | `docs/evidence/7735hs-lineageos24-gap-closure-20261215.json` | `bafyreic4m6njsvj5q2tcl54gqg7ddc3avuizubuzh225od27k7zletw57a` | `protocol-verifier` | `0` |
| **Gate G (dry-run)** | UI/Shell/WebView Headless Contracts (3 surfaces, 32 checks) | `tools/verify-lineageos24-ui-shell-contracts.mts --dry-run` | `bafyreid2futgi4vvypw5325jsvtdfbufstdyxppfgi43i6no6udgftggi4` | `headless-protocol-contract` | `0` |
| **Gate G (committed)** | UI/Shell/WebView Headless Contracts Evidence | `docs/evidence/7735hs-ui-shell-contracts-20261215.json` | `bafyreiedvbe46yn4vblyukbhet2vz3e5hrjgkvu6kvsds2effcyn5xufru` | `headless-protocol-contract` | `0` |
| **Gate H (dry-run)** | Cuttlefish Interactive GUI Dry-Run (7 negative checks) | `tools/verify-cuttlefish-interactive-gui.mts --mode dry-run` | `bafyreien6jftlkdyspkyeissftlko4diwhjmnu3acotmcovhkz7yoriqeq` | `cuttlefish` | `0` |
| **Gate H (live)** | Live Android 17 Awai OS Cuttlefish Interactive GUI (`3/3`) | `docs/evidence/7735hs-cuttlefish-gui-live-20261215.json` | `bafyreifwhhrszx6s226tythmqogv35srpdkclqp75cykd3evlqhnhmjzyu` | `cuttlefish` | `0` |
| **Gate I (dry-run)** | Live OVMF UEFI Secure Boot Dry-Run (PE32+ & 6 negative checks) | `tools/verify-live-ovmf-secureboot.mts --mode dry-run` | `bafyreifnfart7hy43ljfxarkpmyr5jpfu4srsfsw5n4jmmkd5wv57f5go4` | `qemu` | `0` |
| **Gate I (live)** | Live `gad` KVM OVMF UEFI Secure Boot (`3/3` trials, `ZERO_PRIVATE_KEYS`) | `docs/evidence/7735hs-live-ovmf-secureboot-20261215.json` | `bafyreig3dlw2fcchx2tbnepeyfnkjz5scm23xlvj3oiutgspw2st6o5bba` | `qemu` | `0` |
| **Gate J (dry-run)** | Zygote/ART/DEX/APK Differential Oracle Dry-Run (`16` opcodes, `14` negative checks) | `tools/verify-zygote-art-dex-oracle.mts --mode dry-run` | `bafyreiadtkhgysvbetsqw6prng4nhzaldh5myhozecbhuvhc7uzcm7emka` | `cuttlefish` | `0` |
| **Gate J (refresh, 2027-01-03)** | Zygote/ART/DEX/APK software-KVM slice refresh (`kotoba` `10d50297`, pinned Amu `e3e1efb1`): links unchanged 20261216 live Cuttlefish baseline (`5/5` parity, NOT re-executed live) + offline DEX `035` dry-run with separated software-KVM slices `os-zygote-art-apk` (#1567: `72` checks, `22/22` mutants), `os-bionic-linker` (#1566: `67` checks, `20/20` mutants), `os-system-server` (#1564: `86` checks, `21/21` mutants; `9/9` unit tests re-run on `gad`). Live ART/APK runtime, Cuttlefish K11 & physical 7735HS remain fail-closed (`physicalScorePct=0`, `strictHardwareVerified=false`, `hardwareGateScore=0`, `hardwareDrivers=15`) | `docs/evidence/7735hs-zygote-art-oracle-20270103.json` | `bafyreiefvjbsmkyl25oz2feorp7xw3ps7mwnutexdy7gg3iv5byng3v6q4` | `kvm-software-slice-refresh` | `0` |
| **Gate J (live)** | Live `gad` Cuttlefish Zygote64 / `dalvikvm64` (`5/5` parity, `4/4` refused) / APK v2+v3 | `docs/evidence/7735hs-zygote-art-oracle-20261216.json` | `bafyreih5tucm6e7g2v7lrqrg5mbc7t4umtixvp54hjdlhavrekzmupfp5u` | `cuttlefish` | `0` |
| **Gate K (dry-run)** | CTS/VTS Subset Differential Oracle Dry-Run (`4` domains, `16` negative checks) | `tools/verify-cts-vts-differential-oracle.mts --mode dry-run` | `bafyreiecpu5a7r6y3w7tkdhmdwxmtjbjcfarfbbjibwfgo3frnapsgz6tm` | `cuttlefish` | `0` |
| **Gate K (live)** | Live `gad` Cuttlefish Read-Only CTS/VTS Differential Oracle (`365` Binder; sealed `4/4`, now `3/4`: its K4 Green-Cross verdict read the main routing table only and no longer counts, see K4 re-run) | `docs/evidence/7735hs-cts-vts-oracle-20261216.json` | `bafyreihpxfkogcmyzor5iy7bxatri3scw7fcf6q5hjwshuxiv2lddykodi` | `cuttlefish` | `0` |
| **Gate K (widened, live, Awai OS RC147)** | Widened CTS/VTS domains K5-K9 on isolated Awai OS / LineageOS 24 Android 17 Cuttlefish (`vsoc_x86_64`, build `1797949180`, `127.0.0.1:6521`, unprivileged shell, verity enforcing): `5/5` domains pass, checks `33` pass / `0` fail / `5` not-run (both LineageOS K7 checks pass; not-run is never counted) | `docs/evidence/7735hs-cts-vts-widened-20261229.json` | `bafyreifuiv3glhv2kg3rcbhzipzd5x7j6n7acr3hykerj76ttqftomnnzi` | `cuttlefish` | `0` |
| **Gate K (widened, legacy stock)** | Legacy widened CTS/VTS domains K5-K9 on stock Android 17 Cuttlefish (`17174557`, `127.0.0.1:6521`): `5/5` domains pass, `31` pass / `0` fail / `7` not-run | `docs/evidence/7735hs-cts-vts-widened-20261218.json` | `bafyreiapdn7dqmjjry5owv3l77fibkfbbqggplxbmmy2hrzikftmjs6d5y` | `cuttlefish` | `0` |
| **Gate K (K4 re-run, live, Awai OS RC147)** | K4 with per-network Green-Cross check on isolated Awai OS / LineageOS 24 Cuttlefish (`vsoc_x86_64`, build `1797949180`, `127.0.0.1:6521`, unprivileged shell, verity enforcing): as booted `pass` `8/0/0`, egress-off control `pass` `8/0/0` (WebView `157.0.8103.78`, all 3 Green-Cross checks pass; backs `L4.3`); recorded 6520 replay stays `fail` `1/1/6` | `docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json` | `bafyreidqrxqvus25qiy3vkctddw75znyi72lq5vhxzykrt4gpkxs4gc5p4` | `cuttlefish` | `0` |
| **Gate K (K4 re-run, legacy stock)** | Legacy K4 re-run on stock Android 17 Cuttlefish (`17174557`, `127.0.0.1:6521`): as booted `fail` `5/3/0`, egress-off control `fail` `7/1/0` (WebView `149` < `157`); recorded 6520 replay `fail` `1/1/6` | `docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261218.json` | `bafyreif6eqfk5g4qocbu26kh7pwehqrz6tm6khcxd3f5jrxfg76yb3uy24` | `cuttlefish` | `0` |
| **Gate K (AIUEOS subject v4, live)** | Gate K K1-K9 v4 integrated receipt covering ALL **15/15** zero-`.bss` Dual-ISA Ring-0 KVM slices on `kotoba` main `1fedf39b2c07` (pinned Amu `e3e1efb1`; #1558/#1561 retain their recorded `e6aa4c7d` pin): links v3 live `KERNEL_M3_7735HS.ELF` (`1,422,344` B, `99.93%` Kotoba text, `sha256` `7a333499...`, re-verified live on `gad` KVM exit `85`, `[control:no-nic]` trapped exit `87`, `907` boot checks). CTS/VTS checks `2` pass / `0` fail / `58` not-run; separated kernel-layer sub-checks (`countedAsCtsVts=false`): `8` pass / `0` fail / `0` not-run. Separated non-CTS/VTS evidence: live `gad` OVMF 2024.02 KVM UEFI PE32+/AVB2/AB (`3/3` pass, `0` fail, `efiSha256` `e931cd94...`) and `15/15` Dual-ISA Ring-0 kernel slice audits (`1,153` live checks, `312/312` mutants killed, `0` survivors, `45/45` unit tests, `0` audit errors, #1558/#1561-#1574). `physicalScorePct=0`, `strictHardwareVerified=false`, `hardwareGateScore=0`, `hardwareDrivers=15` | `docs/evidence/7735hs-cts-vts-aiueos-subject-v4-20270103.json` | `bafyreigvejlvwhxwrwib6h4ep4gzdyqtlpespzmfengtovynm25tosfppq` | `kvm` | `0` |
| **Gate K (AIUEOS subject v3, live)** | Gate K K1-K9 asked of AIUEOS itself (`kotoba` `17bf58079c52`, pinned Amu `e3e1efb1`): `KERNEL_M3_7735HS.ELF` (`1,422,344` B, `99.93%` Kotoba text across `17` baseline + `52` harness objects, `sha256` `7a333499...`, exit `85`, `[control:no-nic]` trapped exit `87`, `907` boot checks). CTS/VTS checks `2` pass / `0` fail / `58` not-run; separated kernel-layer sub-checks (`countedAsCtsVts=false`): `8` pass / `0` fail / `0` not-run (4 MiB W^X ceiling per `kotoba` #1504, 26/26 v3 boot markers). Separated non-CTS/VTS evidence: live `gad` OVMF 2024.02 KVM UEFI PE32+/AVB2/AB (`3/3` pass, `0` fail, `efiSha256` `e931cd94...`, #1542/#1544/#1548/#1549/#1550/#1557/#1559) and `10/10` zero-`.bss` Dual-ISA Ring-0 kernel slice audits (`0` errors, `30/30` tests, #1558/#1561-#1569). `physicalScorePct=0`, `strictHardwareVerified=false`, `hardwareGateScore=0`, `hardwareDrivers=15` | `docs/evidence/7735hs-cts-vts-aiueos-subject-20270103.json` | `bafyreiaoh7o3isr6rf3nfmlktxzxqmkjhuqimjoekb5ffoqozjjy3zmloe` | `kvm` | `0` |
| **Gate K (AIUEOS subject v2, live)** | Gate K K1-K9 asked of AIUEOS itself: `KERNEL_M3_7735HS.ELF` (`kotoba` `a6116ec6b`, `548,624` B, `99.81%` Kotoba text, `sha256` `181d2701...`, exit `85`, `[control:no-nic]` trapped exit `87`). CTS/VTS checks `2` pass / `0` fail / `58` not-run; separated kernel-layer sub-checks (`countedAsCtsVts=false`): `8` pass / `0` fail / `0` not-run (ELF64 `ET_EXEC`, 4K W^X disjoint, PVH Xen note, no `PT_DYNAMIC`/`PT_INTERP`, C-free TCB, O1 exports, boot invariants) | `docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json` | `bafyreidy5tsfnateal45upqxjq6gro5luknzirwtl4fl67dshem7rdhhgy` | `kvm` | `0` |
| **Gate K (AIUEOS subject v1, legacy)** | Legacy AIUEOS-subject v1 (`kotoba` `fc31c2c33`, exit `85`, 10/10 M3 boot observations): CTS/VTS `2` pass / `0` fail / `58` not-run | `docs/evidence/7735hs-cts-vts-aiueos-subject-20261218.json` | `bafyreigprumg4y5bdbljneo7ewbbewnsenuwttiacfudv6unam4ok4sc5y` | `kvm` | `0` |
| **Gate K (K10 CDD, live, Awai OS RC147)** | Android 17 CDD platform baseline on isolated Awai OS / LineageOS 24 Cuttlefish (`vsoc_x86_64`, build `1797949180`, `127.0.0.1:6521`, unprivileged shell, verity enforcing): `pass` `9` / `0` / `1` not-run (ABI64, Treble, 7/7 core APEX via `[ -d /apex/<mod> ]`, 5/5 CDD features, Conscrypt+FBE, 4/4 swcodec MIME types, GLES `196609`, 4/4 permission/appops/user/device_policy services, forked child `Seccomp=2` on `system_server` + `com.android.systemui` with `zygote64=0` context; StrongBox/Keymaster stays `not-run` behind `KOTOBA-296`) | `docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json` | `bafyreiaaxpipbtqhx7ljaf7hgfrwcxqhqooehgae7uenrkizzk6gdq4fym` | `cuttlefish` | `0` |
| **Gate K (K11 Framework/Meiji, live, Awai OS RC147)** | Framework/LineageOS 24 & L9 Awai/Manimani parity on isolated Awai OS / LineageOS 24 Cuttlefish (`vsoc_x86_64`, build `1797949180`, `127.0.0.1:6521`, metadata/hashes only, zero raw PNG committed): honest `fail` `8` / `4` / `0` (passes 10/10 SystemServer core services, sanitized dumpsys health, SurfaceFlinger `HWC display 0` `720x1280@320dpi` `77` layers, InputFlinger `6` devices, in-memory PNG metadata `71,267` B `sha256:81f3a346...`, LineageOS `24.0` + `24` packages, WebView `157.0.8103.78`, SELinux/mount boundaries; honestly fails `network.awai.home`, `network.awai.store`, `network.itonami.app`, and Awai FS/WNFS absent on RC147) | `docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json` | `bafyreidlp4a32bvv3uasiyhhzqzoip3itc72mn74kpiv5heizune4xstci` | `cuttlefish` | `0` |
| **Pre-Flight (dry-run)** | Rule (1)/(8) Comet Q & Lab LAN Inventory Pre-Flight Dry-Run | `tools/probe-7735hs-cometq-inventory.mts --mode dry-run` | `bafyreibd4gj5m6xbgmmkrcr2fron3pzqwbhwqw5kwcfrbysi4hcdmx6naa` | `pre-hardware-inventory-preflight` | `0` |
| **Pre-Flight (live read-only, 2026-12-29)** | Rule (1)/(8) Comet Q Pre-Flight (`blocked-unverified-inventory`, 0 NVMe writes, `cometQReachable=false` from `21mbp`, 10 missing fields) | `docs/evidence/7735hs-cometq-inventory-20261229.json` | `bafyreib4hh6iw7xroph65dzyjtnnvbvysvmsynlwwudcrfz3g3e7oulmz4` | `pre-hardware-inventory-preflight` | `0` |
| **Pre-Flight (live read-only, legacy 2026-12-16)** | Legacy Rule (1)/(8) Comet Q Pre-Flight (`blocked-unverified-inventory`, 0 NVMe writes, `cometQReachable=true`) | `docs/evidence/7735hs-cometq-inventory-20261216.json` | `bafyreicd43xq5zfqngvzclocxbufbz4w75bwqhkl6zsm2uodnvnwc7b2j4` | `pre-hardware-inventory-preflight` | `0` |

**Canonical Source SHA-256 Bindings**:
- `distributions/7735hs-lineageos24/profile.json`: `a8e8e584f89ec4a14fac06e1b1551a9ce45c38354f688ccf68e1db46627093a1`
- `distributions/7735hs-lineageos24/hardware-7735hs.json`: `b0ef044f8443447f294c5c07b0d7fabdc6097e9caf1d75a7e1e031afeb112252`
- `docs/evidence/7735hs-live-qemu-20261215.json`: `0354d74c565120528333988cc2663f8226793458b46bc7f744a535e3a1b49da5`
- `docs/evidence/7735hs-secureboot-avb2-20270103.json`: `7e7f5300703b218e9759467f1a4694219da859f3f422f538a4c2da5009c7147d`
- `docs/evidence/7735hs-secureboot-avb2-20261215.json`: `763d6bcf7ce44d4a148f997653613f6cf97b8711e129e06aa002a57d2035aee8`
- `docs/evidence/7735hs-lineageos24-gap-closure-20261215.json`: `fa59802f2d8491708cf8146df46656295a7fc030b4da7f0ffa265d78809299ff`
- `docs/evidence/7735hs-ui-shell-contracts-20261215.json`: `0f453d83bfe926316bc006ccb6115326821b06042990cbd91a6ce74871f7ed01`
- `docs/evidence/7735hs-cuttlefish-gui-live-20261215.json`: `f00d773cd2294177662c1f2b141f75633212b61521f746b5a3cd6f085f90075c`
- `docs/evidence/7735hs-live-ovmf-secureboot-20261215.json`: `54fe2620cd47422c3660a7ca53f635ce663fd97043edd209f79017c3f979d2d5`
- `docs/evidence/7735hs-zygote-art-oracle-20270103.json`: `2c29d2e27a99792cebc5dac89a50c46ed90f10a3a273ff09c2c38b95e1b67e87`
- `docs/evidence/7735hs-zygote-art-oracle-20261216.json`: `4e06e909ad78d2f759896b312e3de4287841fad4f3536037e6f4ac4a27491681`
- `docs/evidence/aiueos-ghsa-triage-20270103.json`: `8daff6116a90af2fc8416781ec95ec24b733a97126cc1de36c48d0ba12a90bc9`
- `docs/evidence/aiueos-ghsa-triage-20261229.json`: `aa2c8d9426f888c3df5028aefa21e371b9c963fd61b0a6ff36a0e818b1fe3603`
- `docs/evidence/7735hs-cts-vts-oracle-20261216.json`: `793a809772fbca632dfa5425391c68e467a5f069b16e41b3261a90da24fcf042`
- `docs/evidence/7735hs-cts-vts-widened-20261229.json`: `1755b46f203efd892a52463be51496cdd64bb1bdb55e84c1216463c07d84d56b`
- `docs/evidence/7735hs-cts-vts-widened-20261218.json`: `40cd199425cd9a74d75c962cbe238a1e2c6124a2819fedd717e318df5397fd3b`
- `docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json`: `f6cf1d5735a935db9415c0572fd51d01bf0f245b51e422e3197ec2b799e49eac`
- `docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261218.json`: `9e0e8ca1d7a5a0360fba71aff6d63d58041daeb7e3d43023450a6ab39d62da8c`
- `docs/evidence/7735hs-cts-vts-aiueos-subject-v4-20270103.json`: `fb4c92f27e97c69c308dfaaeb677bfd8e0fcdaf397a2cd8a059e5abf1e10f7f2`
- `docs/evidence/7735hs-cts-vts-aiueos-subject-20270103.json`: `58924d24c0a1b3d45fce914c5b6b8e01a9c54ab7dea39ddd107e4a091596ec7e`
- `docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json`: `f1da2004f8f2328c9502e908e92bcb7435ce80b610130355db5de589a56bf386`
- `docs/evidence/7735hs-cts-vts-aiueos-subject-20261218.json`: `be19687746b307b70447b760ad1b3fecdf537c4c4d5671842d054ed2bc8e18d1`
- `docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json`: `d23c3c52e5fef7c5c2b7905caff222e85d07e105d73bfe1ab1cf73902b5e6826`
- `docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json`: `9b832d72d83739fcd8e1545e7ea6873c063e7007606cb436334c2b4f2d786d14`
- `docs/evidence/7735hs-cometq-inventory-20261229.json`: `e06969fbdfeece1587ed487b1fc5abf8bab76ed64c947f882694e6e31b9882f0`
- `docs/evidence/7735hs-cometq-inventory-20261216.json`: `82409d019dcb46bbaaa4fb4ec2db36c6ab4009d469ea22dc0025bea1df1c9ccb`

---

## 2. 36-Surface LineageOS 24 Conformance Matrix / 36 サーフェス適合マトリクス

Zero score inflation (`physicalScorePct: 0` for all 36 surfaces; `network-awai/awai-os@913c6baa` is read-only Otehon oracle only, never runtime fallback):

| Category / 分類 | Count | Meaning / 意味 |
|---|---:|---|
| `implementedInOracleOrQemu` | **31 / 36** | Verified across golden differential oracle, live QEMU/OVMF, Gate C Secure Boot/AVB2/Green-Cross crypto-sim, Gate I live EDK2 OVMF UEFI Secure Boot (`gad` KVM positive signed + unsigned/tampered Access Denied), Gate F protocol verifiers, Gate G headless UI/Shell/WebView contracts (`3/3`), Gate H live Android 17 Awai OS Cuttlefish (`127.0.0.1:6520`, `vsoc_x86_64_only`) interactive GUI (`3/3` closing `L7.2`, `L9.1`, `L9.4`), Gate J live Zygote64/ART/DEX/APK parity, and Gate K live read-only CTS/VTS subset differential oracle (`4/4` domains). Still `0%` physical score. |
| `remainingPreHardwareEngineeringGap` | **0 / 36** | All pre-hardware engineering gaps closed (`L7.2`, `L9.1`, `L9.4` proven live in Gate H Cuttlefish interactive GUI: `interactiveCuttlefishGuiVerifiedCount: 3`, `headlessProtocolContractVerifiedCount: 3`). |
| `requiresPhysical7735hsOrThirdPartyReadback` | **5 / 36** | Strictly requires physical AMD Ryzen 7 7735HS silicon/peripherals & third-party readback (`L3.2` Yellow Carp 12-blob amdgpu, `L3.3` RDNA2 KMS/hotplug/audio, `L4.1` Realtek `r8169`, `L4.2` Wi-Fi/BT/Intel `igc`, `L8.2` ACPI suspend/resume & power). |

**Explicit Gate G + Gate H + Gate I + Gate J + Gate K + Rule (1)/(8) Pre-Flight Coverage (`KOTOBA-296` / `KOTOBA-1036`)**:
- **Gate G Headless Protocol Contracts (`3/3`)**: `L7.2` (`evdev`/HID/touchpad normalizer, bounded RFC 3629 UTF-8 editor, Japanese IME FSM), `L9.1` (Awai Home `network.awai.home` Meiji launcher/dock/notification/settings 5-way grant intersection), `L9.4` (Browser/WebView 157 strict HTTPS-only, CSP, file-picker jail, VP9/AV1/Opus headers, Green-Cross `egress-off` dApp launch).
- **Gate H Live Android 17 Cuttlefish Interactive GUI (`3/3` on `gad` `127.0.0.1:6520` `vsoc_x86_64_only`)**: `L7.2` SurfaceFlinger/HWComposer (`93` layers, `CrosvmDisplay` `1920x1080@60Hz`, non-blank PNG screencap metadata `445,671` B, Shannon entropy `7.9846` bits/B, `240` distinct sampled colors, SHA-256 `9f9b4fcf...`, zero raw PNG committed), `L9.1` live `com.android.systemui` + `network.awai.home` + `com.android.launcher3` + active window focus, `L9.4` live `com.android.webview` `157.0.8103.78` valid provider + `org.chromium.webview_shell` + sandboxed renderer.
- **Gate I Live `gad` KVM EDK2 OVMF UEFI Secure Boot (`3/3` trials, `ZERO_PRIVATE_KEYS`)**: Positive `sbsign`-signed freestanding `x86_64` PE32+ EFI executed under `q35,smm=on` + `OVMF_CODE_4M.secboot.fd` (readonly) + isolated `OVMF_VARS_4M.snakeoil.fd` copy printing `AIUEOS_OVMF_SECBOOT_SIGNED_EXEC_OK` (`exitCode=0`); Negative A (unsigned EFI) refused with `Access Denied`; Negative B (1-byte tampered `.text` at `0x200`) refused with `Access Denied`.
- **Gate J Live `gad` Cuttlefish Zygote64 / ART `dalvikvm64` / DEX `035` / APK v2+v3 Differential Oracle (`KOTOBA-1050`)**: J1 `zygote64` (`PID 612`, `PPID 1`, `root`), `system_server` (`PID 862`, `PPID 612`, `system`), `app_process64` ELF64 `EM_X86_64`; J2 `5/5` positive DEX `035` bit-exact stdout parity between live `/apex/com.android.art/bin/dalvikvm64` and pure-TS 16-opcode `aosp_dex_art_vm` + `4/4` negative DEX cases (`corrupt-adler32`, `invalid-magic`, `truncated-code-item`, `illegal-opcode`) rejected fail-closed by both (`exitCode=1`), with `/data/local/tmp/aiueos-art-oracle` cleanup verified absent; J3 live `pm list packages` (`156` packages) + `/system/app/BookmarkProvider/BookmarkProvider.apk` `"APK Sig Block 42"` v2 (`0x7109871a`) + v3 (`0xf05368c0`) framing + v1-only / size-mismatch / signer-downgrade refusal.
- **Gate K Live `gad` Cuttlefish Read-Only CTS/VTS Subset Differential Oracle (`KOTOBA-1045` / `KOTOBA-1052`, `3/4` domains still counted, `9` surfaces, `16` negative self-checks)**: Strictly targets `127.0.0.1:6520` (`vsoc_x86_64_only`, Android `17`) in read-only mode covering K1 Binder service registry (`365` services), `getenforce === "Enforcing"`, and `kotoba.grant` default-deny; K2 Bionic `/apex/com.android.runtime/bin/linker64` ELF64 W^X/`PT_GNU_RELRO`/non-exec stack + `libc.so` `PT_TLS` + `/linkerconfig/ld.config.txt` namespace isolation (`com_android_art`, `com_android_runtime`); K3 live Zygote64/ART `/apex/com.android.art/bin/dalvikvm64` + offline DEX `035` parity + APK v2/v3 signing block verification; K4 SurfaceFlinger HWC display + WebView >= `157` provider + Green-Cross default egress-off boundary. The sealed K4 Green-Cross verdict read the main `ip route` table only; the recorded 6520 ConnectivityService routes hold a per-network `0.0.0.0/0 -> 192.168.97.1` default route, so under the stricter check (main table, `ip route show table all`, `dumpsys connectivity`) K4 fails and `L4.3` is no longer backed by Gate K.
- **Non-Destructive Rule (1)/(8) Comet Q & Lab LAN Inventory Pre-Flight (`KOTOBA-1036`, `blocked-unverified-inventory`)**: Read-only probe of Comet Q (`glkvm.local` / `192.168.1.34` TCP `443` & `80` reachable) + authoritative local hardware anchor (`deviceId: 7735hs-shipment-1`, `abi: x86_64`, `512e`) evaluated against `owner-gates-policy.mts` Rules (1) & (8). Because `serialSha256`, `imageSha256`, `rollbackPathVerified`, `targetDeviceConfirmed`, and `inventory.inventoryId` cannot be verified without guessing, physical flashing fails closed with `admissibleForPhysicalFlash: false`, `status: "blocked-unverified-inventory"`, `zeroNvmeWritesConfirmed: true`, `zeroOsFlashingConfirmed: true`.

---

## 3. Non-Destructive Physical Preflight Checks / 非破壊実機プリフライト確認

Perform these **read-only** checks on the physical reference machine (`7735hs-shipment-1`, **owner-gated only**) before writing any disk sectors or sealing a physical receipt. Never mutate `gad /` or run macOS GUI/Keychain/TCC checks (`ADR-0011`).

| # | Check ID | EN (Exact Expected Value) | JA (確認項目・フェイルクローズ条件) |
|---|---|---|---|
| 0 | `preflight-00-cometq-inventory-rule8` | Run [`tools/probe-7735hs-cometq-inventory.mts`](../tools/probe-7735hs-cometq-inventory.mts) (`owner-gates-policy.mts` Rules 1 & 8) for Comet Q (`glkvm.local` / `192.168.1.34`) & Lab LAN inventory (`serialSha256`, `ABI=x86_64`, `imageSha256`, `stopConditions`, `rollbackPathVerified`) with **zero NVMe writes and zero OS flashing**. Fail closed as `blocked-unverified-inventory` (`admissibleForPhysicalFlash: false`) if ANY field cannot be verified without guessing. | 2026-12-16 Rule (1)/(8) に従い Comet Q / Lab LAN インベントリ（シリアル・ABI・イメージハッシュ・停止条件・ロールバック経路）を非破壊検証。1 項目でも未確認なら `blocked-unverified-inventory` で即遮断。 |
| 1 | `preflight-01-identity-cpuid` | Verify SMBIOS UUID `E17C4588-8669-66FC-1CAF-0C47A9609D20` and CPUID `AuthenticAMD`, Family `25` (`0x19`), Model `68` (`0x44`), `8C/16T`, `hypervisorPresent: false`. | SMBIOS UUID と CPUID を読取り専用で確認。ハイパーバイザビット立上りまたは不一致時は即拒否。 |
| 2 | `preflight-02-nvme-512e-gpt` | Confirm NVMe disk size `256,060,514,304` B, **512e** (`logicalSectorBytes: 512`, `physicalSectorBytes: 4096`), and exact 14-part A/B GPT (`diskGuid: DE8E770F-775E-4D96-8ACD-E3AF4ED8DF1D`). **Refuse 4Kn (`4096` B logical).** | NVMe 容量・**512e（論理 512 B）**・14 パーティション A/B GPT を確認。**4Kn ディスクはフェイルクローズ拒否。** |
| 3 | `preflight-03-uefi-secure-boot` | Confirm UEFI Secure Boot enabled with product keys `PK-v1`, `KEK-v1`, `db-v1`, `db-v2` enrolled (read-only EFI variable check). | UEFI Secure Boot 有効化および `PK-v1` / `KEK-v1` / `db-v1` / `db-v2` 登録を確認（秘密鍵は一切出力しない）。 |
| 4 | `preflight-04-yellow-carp-gpu` | Confirm `amdgpu` loaded all **12** `amdgpu/yellow_carp_*.bin` blobs (`linux-firmware` `20261019`, rev `a2dcb924f0897368b0b4f305cbf9808cdda90ce0`) for Radeon 680M. | Radeon 680M 用 Yellow Carp ファームウェア 12 個のロード完了を確認。1 つでも欠損時は拒否。 |
| 5 | `preflight-05-nic-and-greencross` | Confirm Ethernet NIC driver in `{r8169, e1000e, igc}`, Green-Cross default `egress: "off"`, and zero secrets / private keys (`ADR-0093`, `ADR-2608130100`). | 実機 NIC ドライバおよび Green-Cross `egress: "off"`・秘密鍵ゼロ露出（`ADR-0093`）を確認。 |
| 6 | `preflight-06-scorecard-and-third-party-readback` | Capture all **55** ChromeOS-grade Scorecard v1 rows (weight sum `100`, `device`/`release` evidence per row) and collect independent third-party readback (`verifierId !== executorId`). | 55 項目（重み合計 `100`）すべてに実機証跡を紐づけ、実行者と異なる第三者検証者のリードバックを取得。 |

### 3.1 Ready-to-Fill 10-Field Comet Q Owner Inventory Schema & Template (`KOTOBA-1036` / `KOTOBA-296`)

- **JSON Schema (Draft 2020-12)**: [`docs/schemas/7735hs-cometq-owner-inventory.schema.json`](./schemas/7735hs-cometq-owner-inventory.schema.json)
- **Ready-to-fill Owner Template/Checklist**: [`docs/schemas/7735hs-cometq-owner-inventory.template.json`](./schemas/7735hs-cometq-owner-inventory.template.json) (all 10 missing fields explicitly left `null`/`false`; zero guessed values, zero raw hardware serial numbers, zero secrets).
- Emit a fresh copy anytime: `node tools/probe-7735hs-cometq-inventory.mts --emit-owner-template --out ./owner-inventory-filled.json`
- Validate the filled copy read-only (zero NVMe writes, zero OS flashing, keeps `physicalScorePct: 0` / `strictHardwareVerified: false` / `requiresOwnerPhysicalGate: true`):
  `node tools/probe-7735hs-cometq-inventory.mts --mode live-readonly --inventory-file ./owner-inventory-filled.json --out docs/evidence/7735hs-cometq-inventory-filled.json`

---

## 4. Exact Verification & Physical Acceptance Commands / 検証・実機受入コマンド

### 4.1 Pre-Hardware Readiness Verification (Any Workstation / CI)

```text
# Verify Sonzai OaC generated artifacts have zero drift (exit 0)
node tools/sonzai-aiueos-codegen.mts --check

# Verify committed 11-gate composite readiness receipt and all 25 child CIDs (exit 0)
node tools/run-7735hs-p5-readiness-suite.mts --verify docs/evidence/7735hs-p5-readiness-20261216.json

# Run full readiness suite dry-run across all 11 sub-gates (zero files written)
node tools/run-7735hs-p5-readiness-suite.mts --dry-run

# Verify individual committed evidence files, Rule (1)/(8) Comet Q pre-flight, and manifest
node tools/build-7735hs-p5-manifest.mts --dry-run
node tools/verify-7735hs-secure-boot-avb-20270103.mts --verify docs/evidence/7735hs-secureboot-avb2-20270103.json
node tools/verify-7735hs-secure-boot-avb.mts --verify docs/evidence/7735hs-secureboot-avb2-20261215.json
node tools/verify-lineageos24-gap-surfaces.mts --verify docs/evidence/7735hs-lineageos24-gap-closure-20261215.json
node tools/verify-lineageos24-ui-shell-contracts.mts --verify docs/evidence/7735hs-ui-shell-contracts-20261215.json
node tools/verify-cuttlefish-interactive-gui.mts --verify docs/evidence/7735hs-cuttlefish-gui-live-20261215.json
node tools/verify-live-ovmf-secureboot.mts --verify docs/evidence/7735hs-live-ovmf-secureboot-20261215.json
node tools/verify-zygote-art-dex-oracle-20270103.mts --verify docs/evidence/7735hs-zygote-art-oracle-20270103.json
node tools/verify-zygote-art-dex-oracle.mts --verify docs/evidence/7735hs-zygote-art-oracle-20261216.json
node tools/verify-aiueos-ghsa-triage-20270103.mts --verify docs/evidence/aiueos-ghsa-triage-20270103.json
node tools/verify-aiueos-ghsa-triage.mts --verify docs/evidence/aiueos-ghsa-triage-20261229.json
node tools/verify-cts-vts-differential-oracle.mts --verify docs/evidence/7735hs-cts-vts-oracle-20261216.json
node tools/verify-cts-vts-widened-domains.mts --verify docs/evidence/7735hs-cts-vts-widened-20261229.json
node tools/verify-cts-vts-widened-domains.mts --verify docs/evidence/7735hs-cts-vts-widened-20261218.json
node tools/verify-cts-vts-k4-green-cross-rerun.mts --verify docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261229.json
node tools/verify-cts-vts-k4-green-cross-rerun.mts --verify docs/evidence/7735hs-cts-vts-k4-green-cross-rerun-20261218.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-v4-20270103.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-20270103.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-20261229.json
node tools/verify-cts-vts-aiueos-subject.mts --verify docs/evidence/7735hs-cts-vts-aiueos-subject-20261218.json
node tools/verify-cts-vts-k10-cdd-platform.mts --verify docs/evidence/7735hs-cts-vts-k10-cdd-20261229.json
node tools/verify-cts-vts-k11-framework-meiji.mts --verify docs/evidence/7735hs-cts-vts-k11-framework-meiji-20261229.json
node tools/probe-7735hs-cometq-inventory.mts --verify docs/evidence/7735hs-cometq-inventory-20261229.json
node tools/probe-7735hs-cometq-inventory.mts --verify docs/evidence/7735hs-cometq-inventory-20261216.json
node --test tools/*.test.mts tools/generated/*.test.mts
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
