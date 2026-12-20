# DriverGate results on LOLDrivers vulnerable drivers

Run on 2026-12-16. DriverGate flagged **1840 of 1917 files (96.0%)** and missed 77.

- **Samples:** every downloadable sample in the "vulnerable driver" category of [loldrivers.io](https://www.loldrivers.io/?category=vulnerable+driver), one batch per page of the site as of that date. All MD5s matched the filenames.
- **Tool:** `drivergate check FILE`, release build, engine source at commit `b94b93a`, no reference file and no threat intelligence.
- **Unique samples:** 1899. Some appear in more than one batch, including 12 page 3 samples that are in both Batch 2 and Batch 3.

## How results were counted

- **Detected:** DriverGate gave a caution ("powerful abilities" or "does more than expected").
- **Unsuccessful:** any other result, including "couldn't tell". These files are in each batch's `Unsuccessful Detection` folder.

**This is not an accuracy figure.** A caution means the driver has powerful or unexpected abilities, not that DriverGate found a vulnerability. No safe drivers were tested, so the false alarm rate is unknown.

## Summary

| DriverGate result | Counted as | Files | Share |
|---|---|---|---|
| This driver has powerful abilities | Detected | 1830 | 95.5% |
| This driver does more than expected | Detected | 10 | 0.5% |
| We can't look inside this driver | Unsuccessful | 58 | 3.0% |
| No warning signs found | Unsuccessful | 7 | 0.4% |
| This file looks damaged | Unsuccessful | 6 | 0.3% |
| We could only check part of this driver | Unsuccessful | 3 | 0.2% |
| This is a regular program, not a driver | Unsuccessful | 3 | 0.2% |
| **Total** | | **1917** | |

Leaving out the 58 files built for processors DriverGate doesn't support, it flagged 1840 of 1859 (99.0%).

## Results by batch

| Batch | Files | Detected | Unsuccessful | Detected % |
|---|---|---|---|---|
| 1 | 16 | 15 | 1 | 93.8% |
| 2 | 27 | 27 | 0 | 100.0% |
| 3 | 61 | 61 | 0 | 100.0% |
| 4 | 27 | 26 | 1 | 96.3% |
| 5 | 31 | 31 | 0 | 100.0% |
| 6 | 35 | 35 | 0 | 100.0% |
| 7 | 22 | 22 | 0 | 100.0% |
| 8 | 21 | 21 | 0 | 100.0% |
| 9 | 26 | 26 | 0 | 100.0% |
| 10 | 13 | 13 | 0 | 100.0% |
| 11 | 15 | 15 | 0 | 100.0% |
| 12 | 12 | 12 | 0 | 100.0% |
| 13 | 12 | 12 | 0 | 100.0% |
| 14 | 13 | 13 | 0 | 100.0% |
| 15 | 38 | 38 | 0 | 100.0% |
| 16 | 21 | 20 | 1 | 95.2% |
| 17 | 18 | 17 | 1 | 94.4% |
| 18 | 17 | 16 | 1 | 94.1% |
| 19 | 23 | 23 | 0 | 100.0% |
| 20 | 15 | 14 | 1 | 93.3% |
| 21 | 101 | 101 | 0 | 100.0% |
| 22 | 111 | 109 | 2 | 98.2% |
| 23 | 40 | 40 | 0 | 100.0% |
| 24 | 19 | 19 | 0 | 100.0% |
| 25 | 67 | 55 | 12 | 82.1% |
| 26 | 95 | 95 | 0 | 100.0% |
| 27 | 18 | 17 | 1 | 94.4% |
| 28 | 20 | 18 | 2 | 90.0% |
| 29 | 76 | 72 | 4 | 94.7% |
| 30 | 177 | 163 | 14 | 92.1% |
| 31 | 300 | 292 | 8 | 97.3% |
| 32 | 66 | 66 | 0 | 100.0% |
| 33 | 95 | 95 | 0 | 100.0% |
| 34 | 12 | 12 | 0 | 100.0% |
| 35 | 10 | 10 | 0 | 100.0% |
| 36 | 47 | 27 | 20 | 57.4% |
| 37 | 12 | 9 | 3 | 75.0% |
| 38 | 8 | 8 | 0 | 100.0% |
| 39 | 23 | 23 | 0 | 100.0% |
| 40 | 31 | 29 | 2 | 93.5% |
| 41 | 18 | 18 | 0 | 100.0% |
| 42 | 15 | 12 | 3 | 80.0% |
| 43 | 55 | 55 | 0 | 100.0% |
| 44 | 5 | 5 | 0 | 100.0% |
| 45 | 20 | 20 | 0 | 100.0% |
| 46 | 13 | 13 | 0 | 100.0% |
| **Total** | **1917** | **1840** | **77** | **96.0%** |

## Unsuccessful detections

### No warning signs found (7)

The most serious misses: DriverGate gave a known vulnerable driver a clean result.

| Batch | Driver | Sample (MD5) | Processor |
|---|---|---|---|
| 1 | tmnciesc.sys | `0e21f1bd9c7eeb87665213810735b56c` | x86-64 |
| 4 | giveio.sys | `77ebf3e9386daa51551af429052d88d0` | x86 |
| 16 | shimano32.sys | `c047c92696e5cef5485a22df97e6646e` | x86-64 |
| 27 | spf.sys | `c4bacbaea0b1ae94c6c9583ba27b2fbe` | x86-64 |
| 40 | netfilterdrv.sys | `6133e1008f8c6fc32d4b1a60941bab85` | x86-64 |
| 40 | netfilterdrv.sys | `9258e3cb20e24a93d4afdee9f5a0299c` | x86-64 |
| 42 | PanMonFltX64.sys | `0067c788e1cb174f008c325ebde56c22` | x86-64 |

### This file looks damaged (6)

The `goblin` parser rejected the whole file, so nothing was analysed.

| Batch | Driver | Sample (MD5) | Processor | Cause |
|---|---|---|---|---|
| 17 | CSAgent.sys | `988d7cdc386b2731acc86bbc883e5f31` | x86-64 | Parser rejected the exception table address |
| 18 | isodrivep64.sys | `1c9c646cf39c9e3ecd0e061bf5f21551` | x86-64 | Parser rejected the exception table address |
| 28 | yyprotect64.sys | `44c491b809823eba8747e08f3ec68829` | x86-64 | Parser rejected the exception table address |
| 37 | dbutil_2_3.sys | `d2fd132ab7bbc6bbb87a84f026fa0244` | x86-64 | Parser could not read a name |
| 42 | ProtectS.sys | `3db2afc15e7cc78bd11f4c726060db5c` | x86-64 | Parser rejected the exception table address |
| 42 | ProtectS.sys | `986f083e5fd01eea4ec3b2575a110a95` | x86-64 | Parser rejected the exception table address |

### We could only check part of this driver (3)

No warning signs in the part that was read, but less than 60% of the code was decoded.

| Batch | Driver | Sample (MD5) | Processor |
|---|---|---|---|
| 22 | nvoclock.sys | `d1e57c74bafa56e8e2641290d153f4d2` | x86-64 |
| 22 | nvoclock.sys | `de331f863627dc489f547725d7292bbd` | x86-64 |
| 28 | VBoxUSBMon.sys | `0f651c53a63cef2d96be95c1638fa5bc` | x86 |

### This is a regular program, not a driver (3)

DriverGate classified these as ordinary programs and did not look further.

| Batch | Driver | Sample (MD5) | Processor |
|---|---|---|---|
| 29 | aswArPot.sys | `13e5678932fe26a7a7f864acbff40e82` | x86-64 |
| 37 | Dh_Kernel_10.sys | `51207adb8dab983332d6b22c29fe8129` | x86-64 |
| 37 | Dh_Kernel.sys | `98763a3dee3cf03de334f00f95fc071a` | x86-64 |

### We can't look inside this driver (58)

DriverGate only reads x86 and x86-64 code.

| Batch | Driver | Sample (MD5) | Processor |
|---|---|---|---|
| 20 | RtsPer.sys | `807a860e330865e932e17b8a699ff5ea` | ARM64 |
| 25 | HWiNFO32.SYS | `2293aa65ada1c1d15a1ffb596612aee3` | Itanium |
| 25 | HWiNFO32.SYS | `28042093c08db49d0e0dc1903cf46907` | Itanium |
| 25 | HWiNFO64I.SYS | `31e8d7b070dcc6cd92cec9d6d2254afe` | Itanium |
| 25 | HWiNFO32.SYS | `49dbc80ecf8e331ff828b964e491621b` | Itanium |
| 25 | HWiNFO32.SYS | `52c7dac60d4b5c673441da38983df4ad` | Itanium |
| 25 | HWiNFO32.SYS | `6b5a579b2039eaa97b1694468dab2119` | Itanium |
| 25 | HWiNFO32.SYS | `76c8d022c6788a3b29ebc19e8d7956c4` | Itanium |
| 25 | HWiNFO32.SYS | `7ceb48348ecd008c97bb5f74bdbea843` | Itanium |
| 25 | HWiNFO32.SYS | `8602bd2326f95beecf25fded10f5bc8a` | Itanium |
| 25 | HWiNFO32.SYS | `a058cb2f78d6c44d26def1e264d67e78` | Itanium |
| 25 | HWiNFO32.SYS | `a57afed9703b5893fbfee5f9710b8aee` | Itanium |
| 25 | HWiNFO32.SYS | `ecbc7e628a7ea22a3b90d9b16a948707` | Itanium |
| 29 | atillk64.sys | `27d21eeff199ed555a29ca0ea4453cfb` | Itanium |
| 29 | atillk64.sys | `7461f0f9b931044a9d5f1d44eb4e8e09` | Itanium |
| 29 | atillk64.sys | `ee59b64ae296a87bf7a6aee38ad09617` | Itanium |
| 30 | cpuz.sys | `047c06d4d38ea443c9af23a501c4480d` | Itanium |
| 30 | cpuz.sys | `212bfd1ef00e199a365aeb74a8182609` | Itanium |
| 30 | cpuz.sys | `279f3b94c2b9ab5911515bc3e0ecf175` | Itanium |
| 30 | cpuz.sys | `2ff629de3667fcd606a0693951f1c1a9` | Itanium |
| 30 | cpuz.sys | `332db70d2c5c332768ab063ba6ac8433` | Itanium |
| 30 | cpuz.sys | `549e5148be5e7be17f9d416d8a0e333e` | Itanium |
| 30 | cpuz.sys | `557fd33ee99db6fe263cfcb82b7866b3` | Itanium |
| 30 | cpuz.sys | `8ea94766cd7890483449dc193d267993` | Itanium |
| 30 | cpuz.sys | `9cc757a18b86408efc1ce3ed20cbcdac` | Itanium |
| 30 | cpuz.sys | `a610cd4c762b5af8575285dafb9baa8f` | Itanium |
| 30 | cpuz.sys | `c046ca4da48db1524ddf3a49a8d02b65` | Itanium |
| 30 | cpuz.sys | `d6c4baecff632d6ad63c45fc39e04b2f` | Itanium |
| 30 | cpuz.sys | `e747f164fc89566f934f9ec5627cd8c3` | Itanium |
| 30 | cpuz.sys | `f60a9b88c6ff07d4990d8653d0025683` | Itanium |
| 31 | sandra.sys | `0be4a11bc261f3cd8b4dbfebee88c209` | Itanium |
| 31 | iQVW64.SYS | `5adebdb94abb4c76dad2b7ecb1384a9d` | Itanium |
| 31 | procexp.Sys | `6b3abe55c4d39e305a11b4d1091dfaac` | Itanium |
| 31 | iQVW64.SYS | `c796a92a66ec725b7b7febbdc13dc69b` | Itanium |
| 31 | iQVW64.SYS | `cebf532d1e3c109418687cb9207516ad` | Itanium |
| 31 | iQVW64.SYS | `de4001f89ed139d1ed6ae5586d48997a` | Itanium |
| 31 | iQVW64.SYS | `e1ebc6c5257a277115a7e61ee3e5e42f` | Itanium |
| 31 | procexp.Sys | `fea9319d67177ed6f36438d2bd9392fb` | ARM64 |
| 36 | CITMDRV_IA64.sys | `010c0e5ac584e3ab97a2daf84cf436f5` | Itanium |
| 36 | CITMDRV_IA64.sys | `14eead4d42728e9340ec8399a225c124` | Itanium |
| 36 | CITMDRV_IA64.sys | `2128e6c044ee86f822d952a261af0b48` | Itanium |
| 36 | CITMDRV_IA64.sys | `40bc58b7615d00eb55ad9ba700c340c1` | Itanium |
| 36 | CITMDRV_IA64.sys | `42f7cc4be348c3efd98b0f1233cf2d69` | Itanium |
| 36 | CITMDRV_IA64.sys | `6909b5e86e00b4033fedfca1775b0e33` | Itanium |
| 36 | CITMDRV_IA64.sys | `7bd840ff7f15df79a9a71fec7db1243e` | Itanium |
| 36 | CITMDRV_IA64.sys | `825703c494e0d270f797f1ecf070f698` | Itanium |
| 36 | CITMDRV_IA64.sys | `839cbbc86453960e9eb6db814b776a40` | Itanium |
| 36 | CITMDRV_IA64.sys | `9007c94c9d91ccff8d7f5d4cdddcc403` | Itanium |
| 36 | CITMDRV_IA64.sys | `9b359b722ac80c4e0a5235264e1e0156` | Itanium |
| 36 | CITMDRV_IA64.sys | `bbe4f5f8b0c0f32f384a83ae31f49a00` | Itanium |
| 36 | CITMDRV_IA64.sys | `c5f5d109f11aadebae94c77b27cb026f` | Itanium |
| 36 | CITMDRV_IA64.sys | `c7a57cd4bea07dadba2e2fb914379910` | Itanium |
| 36 | CITMDRV_IA64.sys | `ed07f1a8038596574184e09211dfc30f` | Itanium |
| 36 | CITMDRV_IA64.sys | `f778489c7105a63e9e789a02412aaa5f` | Itanium |
| 36 | CITMDRV_IA64.sys | `fa173832dca1b1faeba095e5c82a1559` | Itanium |
| 36 | CITMDRV_IA64.sys | `fa222bed731713904320723b9c085b11` | Itanium |
| 36 | CITMDRV_IA64.sys | `fd81af62964f5dd5eb4a828543a33dcf` | Itanium |
| 36 | CITMDRV_IA64.sys | `ff7b31fa6e9ab923bce8af31d1be5bb2` | Itanium |

## Follow-ups

1. Find out why the 7 clean results were missed.
2. Make the parser skip unreadable parts instead of rejecting the file (6 files).
3. Run the same check on ordinary, trusted drivers to measure false alarms.

## Appendix: every file

### Batch 1

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| tmnciesc.sys | `0e21f1bd9c7eeb87665213810735b56c` | **Unsuccessful** | No warning signs found |
| kvcore.sys | `109cdc24ccd4872a3e4bf6f2d4f3c3d4` | Detected | This driver has powerful abilities |
| vdk.sys | `411bf69a3b8b498dbad84d2764ea2878` | Detected | This driver has powerful abilities |
| btfilter.sys | `52043b775e018d1d0c256cf955841565` | Detected | This driver does more than expected |
| ddcdrv.sys | `66c365b542195c1f6e2ff4a7d8f3827c` | Detected | This driver has powerful abilities |
| shield.sys | `77e6a2b6883fb823d95d2d7659fedb1c` | Detected | This driver has powerful abilities |
| shield.sys | `7eb4abddee88a9c63a1a42bec84ab175` | Detected | This driver has powerful abilities |
| shield.sys | `97d6d9e9164354e40b5bcc828c6da3df` | Detected | This driver has powerful abilities |
| vdk.sys | `b0b671c32576d55a02c712b15f167a51` | Detected | This driver has powerful abilities |
| btfilter.sys | `b655e2e9a50e1db45ea492ae1025390f` | Detected | This driver does more than expected |
| usafe.sys | `b709bf7d644f97deb1ac5ef0ce7f4150` | Detected | This driver has powerful abilities |
| FileLock.sys | `b7e232130a7430f3d3fbf1508af81ca7` | Detected | This driver has powerful abilities |
| shield.sys | `e2bfb13653b0569e4c3ddbde10f89493` | Detected | This driver has powerful abilities |
| RCFlCtrl.sys | `e53dd75097a7afbb9bdf68713d47df01` | Detected | This driver has powerful abilities |
| AcFilter64.sys | `e6630341799ba1a97ebd79592daa45ed` | Detected | This driver has powerful abilities |
| tosrfec.sys | `f9e4534f2da02a7cb16152fcead48e57` | Detected | This driver does more than expected |

### Batch 2

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| hax.sys | `01d673c8b80f4df91147e29e6cecefe5` | Detected | This driver has powerful abilities |
| mbamchameleon.sys | `1258a8e1beab105aa96c93aa34dd9ef8` | Detected | This driver has powerful abilities |
| sysdiag.sys | `1b2497558f05c560e25b09c45d033245` | Detected | This driver has powerful abilities |
| vsapint.sys | `3e62bffd59054488001977738bb917c6` | Detected | This driver has powerful abilities |
| 360FsFlt_win10.sys | `3e85c7fef77b908bead77d205596921d` | Detected | This driver has powerful abilities |
| pskmad.sys | `43fe428d3e109c81bb1737afd0f9bfa6` | Detected | This driver has powerful abilities |
| pxscan.sys | `66d4d00c8908888a68b749d91f1e6789` | Detected | This driver has powerful abilities |
| RtsUpx.sys | `788697523de62efdd0cf1812531ce840` | Detected | This driver has powerful abilities |
| 360FsFlt_win10.sys | `88598baf92597ae6955390cbbf2a9c8f` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `8b9c06294510f07360e20bafc26813cf` | Detected | This driver has powerful abilities |
| virtio_rng.sys | `90efcd59ca7522d9733d1493589a2676` | Detected | This driver has powerful abilities |
| atidsmxx.sys | `9702a1ab730d888ce85654f6d8a5f076` | Detected | This driver has powerful abilities |
| IoDrv.sys | `a63d5ed574d0231c958551903c4ddf28` | Detected | This driver has powerful abilities |
| BS_LED64.sys | `aeb412990d1540c294f98da981661cd2` | Detected | This driver has powerful abilities |
| pwdrvio.sys | `c32ecb99ad25e9a04f01c8665df29ef8` | Detected | This driver has powerful abilities |
| AmdTools64.sys | `c430d33293f9abf681899ff0e25de3ac` | Detected | This driver has powerful abilities |
| libwasys.sys | `c64767a1c4ac46caf10e88b266444a25` | Detected | This driver has powerful abilities |
| BSMEM64_W10.sys | `c6e5e575fa7565c6a376773466bbfd8b` | Detected | This driver has powerful abilities |
| kgameprotect.sys | `cb1f1880aafd7d9bbdd70c54e56c9dd0` | Detected | This driver has powerful abilities |
| ccekrnl.dat | `d42b6b79e30f1184728675137652b022` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `e202f26b0ff4f8b1b8c99aec91381212` | Detected | This driver has powerful abilities |
| fortimon3.sys | `e2b86d1430fbb4cdc6d88ad929713d7a` | Detected | This driver has powerful abilities |
| fekern.sys | `ecc5833db5e979c27d10505e01e6859a` | Detected | This driver has powerful abilities |
| AToolsKrnl64.sys | `f0a5d14e0a8acea507ef9a694661e544` | Detected | This driver has powerful abilities |
| AmdTools64.sys | `f3063aeff8b4ca56c6d870302ae80a0d` | Detected | This driver has powerful abilities |
| libwasys.sys | `faf0f09e10c49f78812d593674638ce2` | Detected | This driver has powerful abilities |
| MonProcessControl.sys | `feacb824f30def7732b2b1c2b000ac22` | Detected | This driver has powerful abilities |

### Batch 3

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| hax.sys | `01d673c8b80f4df91147e29e6cecefe5` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `070ae91922ea731bddcb698a94dc9071` | Detected | This driver has powerful abilities |
| hax.sys | `09bfdf7a7f87af879e98c3000d7048cb` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `0a45cf3ae6154920ff83acf5f068f2e9` | Detected | This driver has powerful abilities |
| hax.sys | `0be920b2bfce125b87163809b9936024` | Detected | This driver has powerful abilities |
| mbamchameleon.sys | `1258a8e1beab105aa96c93aa34dd9ef8` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `18d92652e5cb2228ff5930bdfb2236b5` | Detected | This driver has powerful abilities |
| hax.sys | `20afdbd8c895807a95ac17ad70a7d1a1` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `2851fa61fccd312f6066d5e3a7a7ecdc` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `2a8bb097d85e324db56a82adef87a24f` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `2cb15cafe598063d5b6d0f29e5fa8090` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `3084c8d3d86f82f4bd01edb21487c85c` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `31687439066b9f36cb87b56c647a8b43` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `37a3e1139457e47eee2366bfc1bf3fd1` | Detected | This driver has powerful abilities |
| pskmad.sys | `43fe428d3e109c81bb1737afd0f9bfa6` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `446ed415b481ba6abd072c57557c41c2` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `4a6ccef80f711dec4538b89b70c2470e` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `502d0919855df4df066887c617ecdebb` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `50a988e6713bebd969ca98cd97d64267` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `5f481d764ce8224cfb3bdaec4e14adde` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `61fc7b18312a6be25defacbfbb6a3ea1` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `63aeac6044d620dc19e34862480f095c` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `649f89d9dd989b521008657f460968ca` | Detected | This driver has powerful abilities |
| hax.sys | `668e445ce229e319623e32515fa4c6e9` | Detected | This driver has powerful abilities |
| pxscan.sys | `66d4d00c8908888a68b749d91f1e6789` | Detected | This driver has powerful abilities |
| hax.sys | `67707c0139c68f9b508f7455fe963c11` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `6e21d0e36f5960e1462f3316d95e24ff` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `70b092ac10899f88be0930830eb1e4ac` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `75cc064fd2867f84d456e48a82d1e6d0` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `7841c17f62082fbf4c83986d1ce80ee0` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `7aa7cb7fbfad73e3efd1d9e7c1fff457` | Detected | This driver has powerful abilities |
| fekern.sys | `7e3a84e0684abf96af51607db10c3e18` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `7eb4979c86d18e67af92bf25d6a5afdf` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `7fef5d1e5f83028b49da6fdd66194207` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `875c9fc5b2dc7256958d8fedbbfefec3` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `8b9c06294510f07360e20bafc26813cf` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `8f3c74a9a4c8767fec6ccc6aefcbd791` | Detected | This driver has powerful abilities |
| hax.sys | `908af5100aec581ca91a98ca516f6ded` | Detected | This driver has powerful abilities |
| atidsmxx.sys | `9702a1ab730d888ce85654f6d8a5f076` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `996d2571134d2e2ccbd01ec974e0c1c5` | Detected | This driver has powerful abilities |
| hax.sys | `a0c976d84bc63855293709d3388dde48` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `a61f59e9883ec1ab79346e50698d8914` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `b4e60baf4701c61e75929e79978ad5a6` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `b668c532afda4f2cca4ee38b4b1bcad6` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `b9e8ee63ce864b76caa31e8d81d7d0c1` | Detected | This driver has powerful abilities |
| pwdrvio.sys | `c32ecb99ad25e9a04f01c8665df29ef8` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `c6ab95ccccc2eb626d78d9edacf1554a` | Detected | This driver has powerful abilities |
| BSMEM64_W10.sys | `c6e5e575fa7565c6a376773466bbfd8b` | Detected | This driver has powerful abilities |
| kgameprotect.sys | `cb1f1880aafd7d9bbdd70c54e56c9dd0` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `d25b3e8392178be9dbc57730861cd329` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `d8a3c07c80847331630bc6461e486bd1` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `dd1967e48de47ac92ecdc90ed28380a7` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `e09f8892891a19e152af6348e1505559` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `e202f26b0ff4f8b1b8c99aec91381212` | Detected | This driver has powerful abilities |
| fortimon3.sys | `e2b86d1430fbb4cdc6d88ad929713d7a` | Detected | This driver has powerful abilities |
| hax.sys | `e62d7455629aa7b10e4b5061d375b5d9` | Detected | This driver has powerful abilities |
| fekern.sys | `ecc5833db5e979c27d10505e01e6859a` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `f24dd9123fa4b37cc0f16b6173c5ba7b` | Detected | This driver has powerful abilities |
| fbiosdrv.sys | `f83d14af05a9518450ed23e758c825dc` | Detected | This driver has powerful abilities |
| fekern.sys | `fa1a585828ee8097ea2aa7c5306abd1c` | Detected | This driver has powerful abilities |
| AsusSAIO.sys | `fbacc870f517ace0103f713df09acbf4` | Detected | This driver has powerful abilities |

### Batch 4

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| windrvr1251.sys | `0fda09c2037d9620ed267b030e3d2f29` | Detected | This driver has powerful abilities |
| Alinubx.sys | `10b3049f4a954665512eca5d24728c89` | Detected | This driver has powerful abilities |
| sxav64-v1.5.1.sys | `29a53ceac3376e0928a898779adb4c5a` | Detected | This driver has powerful abilities |
| PGPwded.sys | `29b98854c8dbf6f7859ec913b09fc185` | Detected | This driver has powerful abilities |
| WibuKey64.sys | `392dd03ff1b0d32784407853cb400b2e` | Detected | This driver has powerful abilities |
| windrvr1251.sys | `3d6927933e9b0413efcaa7eb7b5c0719` | Detected | This driver has powerful abilities |
| PGPwded.sys | `555705000dd726b10432d3bcf9e36c54` | Detected | This driver has powerful abilities |
| DCRCVDrv.sys | `567c158ee0858f8e941d4ab7a6c18dbc` | Detected | This driver has powerful abilities |
| WibuKey64.sys | `63bcd4467778d02e53cb958afa66e964` | Detected | This driver has powerful abilities |
| WibuKey64.sys | `682588c4c5a28fcef48be859791c95b6` | Detected | This driver has powerful abilities |
| PSKD64.SYS | `741daa162541343e15f0448487ca52c5` | Detected | This driver has powerful abilities |
| giveio.sys | `77ebf3e9386daa51551af429052d88d0` | **Unsuccessful** | No warning signs found |
| windrvr1251.sys | `7c00fb2ab22211127cf8822ae5f4b524` | Detected | This driver has powerful abilities |
| pskmad_64.sys | `9746d407113028f9cdac7031d717203e` | Detected | This driver has powerful abilities |
| xhunter2.sys | `9976ae79fb3887e0243dc159b2b68a48` | Detected | This driver has powerful abilities |
| PGPwded.sys | `99e8631183314b2bd136de34c02c7b09` | Detected | This driver has powerful abilities |
| windrvr1251.sys | `aac64c8f77dc0fda6765326672a90427` | Detected | This driver has powerful abilities |
| windrvr1251.sys | `b16775b5512ee8f760984d4048d3fa71` | Detected | This driver has powerful abilities |
| HP_SWTOOLS_DRIVER.sys | `c3c0be3d23dac6698ba12cea5d7b2dd8` | Detected | This driver has powerful abilities |
| PGPwded.sys | `cf433fa0463e9fba56102bc1436ef7f3` | Detected | This driver has powerful abilities |
| PGPwded.sys | `d5f0f35134135206dd1986b4c8b19794` | Detected | This driver has powerful abilities |
| PGPwded.sys | `e7bc75d787e88ca7b6b3797ea8c4f376` | Detected | This driver has powerful abilities |
| windrvr1251.sys | `ead582d5ca1d9fcb9c4a20b93df66b2f` | Detected | This driver has powerful abilities |
| windrvr1251.sys | `ed91e277e4f55465d152f2588d204951` | Detected | This driver has powerful abilities |
| PGPwded.sys | `ef4d6fa6679fc8dfa9d223408124c884` | Detected | This driver has powerful abilities |
| pskmad_64.sys | `f803473cd0e5d36d02eb58109f1294cd` | Detected | This driver has powerful abilities |
| snxpsamd.sys | `fc673f2b36cc141869db00db309587d2` | Detected | This driver has powerful abilities |

### Batch 5

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| ardrv.sys | `099b1f700fbe9d6cebe21e6edd24ba80` | Detected | This driver has powerful abilities |
| ardrv.sys | `1569d08f94cca34993ae1ccb763de7d0` | Detected | This driver has powerful abilities |
| zntport.sys | `1e712a45f50b2c7cc235e81fb7e06e8f` | Detected | This driver has powerful abilities |
| pstrip64.sys | `23eed24b0a780863df35b500c4ea0733` | Detected | This driver has powerful abilities |
| ktapi.sys | `2c10be1aea72b7bdf07c735a4ad68876` | Detected | This driver has powerful abilities |
| ardrv.sys | `3226c85fee6897a798a566aeb9d0b2f0` | Detected | This driver has powerful abilities |
| ardrv.sys | `3c06828180ffe41164bf353c97c813bb` | Detected | This driver has powerful abilities |
| ardrv.sys | `400dadc6b2cedba270fd1e2ff8295813` | Detected | This driver has powerful abilities |
| 360netmon_wfp.sys | `40f64b91348bed955acf8551853b72a8` | Detected | This driver has powerful abilities |
| QIOMem.sys | `43252ab49c9a43d22aa583c15e96f7b7` | Detected | This driver has powerful abilities |
| ardrv.sys | `50390455e92fb62cbe6a89dbb61037c2` | Detected | This driver has powerful abilities |
| ardrv.sys | `567f0e5ba3865b0c3af7083ca02794d9` | Detected | This driver has powerful abilities |
| MyPortIO_x64.sys | `5a55272db2de6f37b30a0515b0c08383` | Detected | This driver has powerful abilities |
| ardrv.sys | `630c1751ae29f3e1a127afcbcfa7c4d7` | Detected | This driver has powerful abilities |
| IMFForceDelete | `75590850346c74a95d505ea3f8ff4a75` | Detected | This driver has powerful abilities |
| ardrv.sys | `75f0123d41e16a14f98c47a2d40bce68` | Detected | This driver has powerful abilities |
| ardrv.sys | `77bdf1dada2014c98e4e50b2765fbd05` | Detected | This driver has powerful abilities |
| ardrv.sys | `78518c0636da8f3bf1bbeefbeb2b4920` | Detected | This driver has powerful abilities |
| ardrv.sys | `826c6d2e3d80f2d43f7977f998525ad3` | Detected | This driver has powerful abilities |
| KKYUM.sys | `8516410b49bb79c08c19a37c516dad72` | Detected | This driver has powerful abilities |
| AsrDrv107.sys | `894b30abec6e268d1e8b10edc030e8b4` | Detected | This driver has powerful abilities |
| AsrDrv107.sys | `9261f8881611d1b84dfa8b1a54802cf0` | Detected | This driver has powerful abilities |
| ktapi.sys | `96a8b9db2dc9cba8cdf90c7c33fe11c4` | Detected | This driver has powerful abilities |
| ardrv.sys | `a21bc9c04bd840d655bfcd274cc84e40` | Detected | This driver has powerful abilities |
| MonProcessEX.sys | `b32a250d1ef99bb62dd66cea60311f43` | Detected | This driver has powerful abilities |
| ardrv.sys | `c8078d9e8bc13f562631c2a742b42c39` | Detected | This driver has powerful abilities |
| MyPortIO_x64.sys | `cda61b27e94b5ec1f1cde870e59eeabb` | Detected | This driver has powerful abilities |
| ardrv.sys | `e03e68542ce64a1922794f497faeb861` | Detected | This driver has powerful abilities |
| ktapi.sys | `e3c123a2ee4720001ed35d45fa1e57eb` | Detected | This driver has powerful abilities |
| ardrv.sys | `e62c7582ecc0f5a9694f02374c0014ed` | Detected | This driver has powerful abilities |
| CcProtect.sys | `e74d70c851e0c39cdb19af3bd2920efd` | Detected | This driver has powerful abilities |

### Batch 6

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| pmxdrv64.sys | `0bee791c7c7ace453c134e73633c497d` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `0d9bbed76c17b954ec9120bdfb144ec9` | Detected | This driver has powerful abilities |
| NeacSafe64.sys | `1607f41c32e67edf39d0968f332aef9f` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `1a2093b0ca0537ecba6d2c83f2d0e6b7` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `1f06e06a9e64bad05ba9cccfffa92421` | Detected | This driver has powerful abilities |
| EnPortv.sys | `20a783d3d7076d7a51c66e9eac2ae643` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `2bc59df4371b1d1bdcdaa2f4dc119f69` | Detected | This driver has powerful abilities |
| pmxdrv64.sys | `3807073232994eca5dafe266b9674743` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `3b1c40c32b92696d192d846ab4ca2b45` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `3d2a9d56b16831b18de4b4dfd26603c9` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `41b61cad40d1593fae3a9b61257c55b0` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `48c61e32e034b15c5bbae481d7559272` | Detected | This driver has powerful abilities |
| pcdsrvc_x64.sys | `4b5f5774ff1c577b9515fdd2b5c535c5` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `517917ff2e5008c791d007cecab5e335` | Detected | This driver has powerful abilities |
| RootLaser.sys | `58b75386e369e2d536271d36d50af17a` | Detected | This driver has powerful abilities |
| KObjExp.sys | `5f0b029db26afd7852e077ad02c4a031` | Detected | This driver has powerful abilities |
| PCTcore64.sys | `60f19af0a9a26851ad9bc2d981afbac6` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `6352e0b787085eac256c1a8ea41322b7` | Detected | This driver has powerful abilities |
| NeacSafe64.sys | `7296e9a1ef2e6aaafc6915e1eb552780` | Detected | This driver has powerful abilities |
| LECOMAx64.sys | `8ac99a014b36c4cf1eeee98f99410cca` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `8f0577d28c4ff5f71b149f444bfaba8e` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `936835d0e5e7c0273c06bf2cdcaaa0e9` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `96b3465553341b1eb05a2cb2c4140f6b` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `9a1cd3071888ba68fb131f36bcc000e9` | Detected | This driver has powerful abilities |
| KRegExp.sys | `a5406327e13ad633b00bc62353e7dedc` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `af036499a90e70e9ec4121ac4da9f5e2` | Detected | This driver has powerful abilities |
| KObjExp.sys | `af27a89e19e96a2a83a9908f75a12221` | Detected | This driver has powerful abilities |
| KExplore.sys | `b685345355d9fba9af6df590a87948ce` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `cb34be5126520f4c402be3c6f09e11cf` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `d60fcf12d1c9a95f2033173c06c2083d` | Detected | This driver has powerful abilities |
| NeacSafe64.sys | `dcc288fafad0bf3b505c4b44791d423d` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `e1787057703c662e07f022f1bd67d008` | Detected | This driver has powerful abilities |
| LnvMSRIO.sys | `e2b952939b8e9d76cff7d130b797a74d` | Detected | This driver has powerful abilities |
| NeacSafe64.sys | `ebfad15f91e3e4bd7f538c96dc855924` | Detected | This driver has powerful abilities |
| GameDriverX64.sys | `ff3351f67270b2021937cb8a54af3d25` | Detected | This driver has powerful abilities |

### Batch 7

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| xhunter1.sys | `01d01adc1241c8f0a4caf6764439679c` | Detected | This driver has powerful abilities |
| deresute64.sys | `05c0f275cb3270e196d099e13e23612d` | Detected | This driver has powerful abilities |
| 360hvm64.sys | `0b5c4cd701956b332e60ae85b8c3a7ea` | Detected | This driver has powerful abilities |
| Driver_win10.sys | `16371565c1ee97f68ba76fb78e6620e7` | Detected | This driver has powerful abilities |
| deresute64.sys | `165900b09295d79bf0b53f3acd2a9aa3` | Detected | This driver has powerful abilities |
| NGStar.sys | `297a9b187c6897749bc7bb92d02e95c0` | Detected | This driver has powerful abilities |
| unknown.sys | `4e5136230ec590ce6ef038aac6e72cb2` | Detected | This driver has powerful abilities |
| deresute64.sys | `5480873d19c83b3cb8d5542f03c4182d` | Detected | This driver has powerful abilities |
| ProcessCtr.sys | `5ee52684ee22f3ad730b6af7e327d82b` | Detected | This driver has powerful abilities |
| deresute64.sys | `73236c534a805826368406f849ca4e23` | Detected | This driver has powerful abilities |
| bootrepair.sys | `82699276b0f59a2304120a6baaf64a6b` | Detected | This driver has powerful abilities |
| deresute64.sys | `9d9314faa1c0c4962c075c64698a262e` | Detected | This driver has powerful abilities |
| deresute64.sys | `b78864853fc27438b3df480bf3ceddc7` | Detected | This driver has powerful abilities |
| deresute64.sys | `b7d34956622d0adc9242fb3f17944043` | Detected | This driver has powerful abilities |
| xkpsm.sys | `bb08ca77afc108421b8135d22ea6b374` | Detected | This driver has powerful abilities |
| xhunter1.sys | `c61c16de83acabd35ee18e410c1c37c1` | Detected | This driver has powerful abilities |
| Driver_win10.sys | `cb1bec51ceb551bcd522ee61afe3964e` | Detected | This driver has powerful abilities |
| ZYArKit.sys | `d751a1ebc49ecd3ce75ef683878057db` | Detected | This driver has powerful abilities |
| deresute64.sys | `ed96f1a99a3693d40cc302d5ae0840b8` | Detected | This driver has powerful abilities |
| Driver_win10.sys | `f05ed5805c259c3c770db028188b1e75` | Detected | This driver has powerful abilities |
| PGRHostControl.sys | `f0e46578a7fed41c88ec64fdc11d2a72` | Detected | This driver has powerful abilities |
| AppShopDrv103.sys | `ff6d5b0c4d9b2fd12d60656fd031c184` | Detected | This driver has powerful abilities |

### Batch 8

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| bin_intigua_driver64.sys | `0146c74cb125b188dbac4f9fa8ab867e` | Detected | This driver has powerful abilities |
| EneIo64.sys, winio64.sys | `11fb599312cb1cf43ca5e879ed6fb71e` | Detected | This driver has powerful abilities |
| GoFly64.sys | `26b2da88cb95b98b46bb985f67f76154` | Detected | This driver has powerful abilities |
| BdApiUtil.sys | `29e1264dd642b646fbef9bd347b1b860` | Detected | This driver has powerful abilities |
| WinIo64.sys | `34458980db56fbab608ba99b108246cb` | Detected | This driver has powerful abilities |
| AIDA64Driver.sys | `3f053c140e788ae8c230be5b741dc260` | Detected | This driver has powerful abilities |
| 1109.sys | `41c580714dd28bda7da36dc5dc660710` | Detected | This driver has powerful abilities |
| WinIo64.sys | `66ab7f46db42bf52db06840ec3b4deb3` | Detected | This driver has powerful abilities |
| BdApiUtil.sys | `6d46f925df569b488e9b63778ab0d91e` | Detected | This driver has powerful abilities |
| 6c8a.sys | `7039952d33cbef5d5b818a42d83b3cd2` | Detected | This driver has powerful abilities |
| winio64.sys | `7c0b186d1912686cfcb8cd9cdebabe58` | Detected | This driver has powerful abilities |
| AsrCDDrv.sys | `7ee002414a5fa3650d418ebde92e528d` | Detected | This driver has powerful abilities |
| winio64.sys | `8fc6cafd4e63a3271edf6a1897a892ae` | Detected | This driver has powerful abilities |
| winio64.sys | `97221e16e7a99a00592ca278c49ffbfc` | Detected | This driver has powerful abilities |
| devhost.sys | `a8bafdb454162ba3776e551f6b552f8e` | Detected | This driver has powerful abilities |
| WinIo64.sys | `b3225765f3d125af668e077478a671ab` | Detected | This driver has powerful abilities |
| _xyzxbqvb.rdu_GFAC_Sys_x64.sys | `c6016d13579a954adb70e656d2711838` | Detected | This driver has powerful abilities |
| AppVkgr.sys | `d788954cd8f0aa8b45dc497a1653465e` | Detected | This driver has powerful abilities |
| WinIo64.sys | `d91e0b4cf17e1c7f94175dd790df54aa` | Detected | This driver has powerful abilities |
| Amd_RPMC_BiosToolCommonDriver.sys | `eda194abb7d4d0ab3a52ac6147c56402` | Detected | This driver has powerful abilities |
| WinIo64.sys | `f356d371ac517c6655f7321e34bde956` | Detected | This driver has powerful abilities |

### Batch 9

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| CmUpx.sys | `0463f185ac41aa492bd35dceb5de2ffc` | Detected | This driver has powerful abilities |
| bsitf.sys | `04edefd2322c55d396e737a52fde127f` | Detected | This driver has powerful abilities |
| ditpio64.sys | `0928a0e981ebf188ccce402162ec8fb4` | Detected | This driver has powerful abilities |
| d591004.sys | `1ff3fade2ecd00882eefff12ebbb8783` | Detected | This driver has powerful abilities |
| bsitf.sys | `3449f8581980785d6b35d2c85ba8360f` | Detected | This driver has powerful abilities |
| bsitf.sys | `346a00e5b4af2e5e54f29f9e83b63f49` | Detected | This driver has powerful abilities |
| DDDriver.sys | `3802cbf4bdde6f99974b27ee1782e5f9` | Detected | This driver has powerful abilities |
| chinese_cheat_driver.sys | `3ee985c5fd1f5784e15a4d11b3ca70a1` | Detected | This driver has powerful abilities |
| bsitf.sys | `4d59cc4dd2c94cdb78e561f3a422e899` | Detected | This driver has powerful abilities |
| dddriver64Dcsa.sys | `50007d3a8b5d03dc1828202bc1afae41` | Detected | This driver has powerful abilities |
| bsitf.sys | `5450cf5bcbf4d050563621fd44b5293b` | Detected | This driver has powerful abilities |
| BS_RVSIO64.sys | `559e3b07626f694b64576c96599d6955` | Detected | This driver has powerful abilities |
| BiosToolCommonDriver.sys, FDMCJHJYXZITI.sys | `622cca8e67e9056955e0aeb55716a68f` | Detected | This driver has powerful abilities |
| devMemDrv.sys | `63cddb7e887833ecb0aa6c22fe052ed5` | Detected | This driver has powerful abilities |
| bsitf.sys | `66d62669f75297f1ef9c3fc7da023894` | Detected | This driver has powerful abilities |
| bsitf.sys | `684b273804e93966ab33126a19b10081` | Detected | This driver has powerful abilities |
| ControlCenter.sys | `6a784b693da28eb0eb3e8c6e233c0bbd` | Detected | This driver has powerful abilities |
| bsitf.sys | `7afc060df3d17bbaf4d1d97de5aeb7ab` | Detected | This driver has powerful abilities |
| bsitf.sys | `7ce755f7bb9b1e6e300baa84e70590f6` | Detected | This driver has powerful abilities |
| bsitf.sys | `835dd954d9f306f09050fd1751e9e1d2` | Detected | This driver has powerful abilities |
| dddriver64Dcsa.sys | `85eca49a1b9d2787c13b2d32b0f693cb` | Detected | This driver has powerful abilities |
| bsitf.sys | `9559ad8c4b674b6d26e888728933fc2b` | Detected | This driver has powerful abilities |
| bsitf.sys | `ae2454c4b0f2cb159a1d419636658514` | Detected | This driver has powerful abilities |
| DNDrv.sys | `d31c9e4b1aa80d922bfb10b0c780fe2c` | Detected | This driver has powerful abilities |
| bsitf.sys | `f92971e1a7c995959af7d55fc66d2341` | Detected | This driver has powerful abilities |
| bsitf.sys | `fac9a7be193a8c83dd2a2a6ef6a4a64f` | Detected | This driver has powerful abilities |

### Batch 10

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| fastdumpx64.sys | `016c1d3cc193732736eeaeb3094154f2` | Detected | This driver has powerful abilities |
| FoxKeDriver64.sys | `0215d56bfbc9a947b095aff1c31b53ad` | Detected | This driver has powerful abilities |
| fjfwupgd.sys | `23c5262947eed835d8b8997e308c809d` | Detected | This driver has powerful abilities |
| hp64vision.sys | `4e6def72f97b0b8ee66637e41cdd1599` | Detected | This driver has powerful abilities |
| BiosToolCommonDriver.sys, FDMCJHJYXZITI.sys | `622cca8e67e9056955e0aeb55716a68f` | Detected | This driver has powerful abilities |
| evga_kernel_driver-x64.sys | `8dc9504fb5eda1a354971bacffe61ccc` | Detected | This driver has powerful abilities |
| gibepext.sys | `98b2adeb673ec8dfd390af389c32513f` | Detected | This driver has powerful abilities |
| HardwareMon-x86.sys | `99498c8990be78cc7f0fe0d08fee873d` | Detected | This driver has powerful abilities |
| GlobalVistaVentures_v3.sys | `a3e41b5caaabf71f04d110b158fbf2e2` | Detected | This driver has powerful abilities |
| GGProtect64.sys | `b6a0d03122bd968b40ce97c145b491c7` | Detected | This driver has powerful abilities |
| energydriver.sys | `bbab3fcf45d59edf5f19cf70c5ef9562` | Detected | This driver has powerful abilities |
| energydriver.sys | `c8c357be337ef4c99019aa8fe0a09a61` | Detected | This driver has powerful abilities |
| dXIw8eZ9aYxQYzgm.sys | `ee831c7f623190a53ce3f7b9cc3083a7` | Detected | This driver has powerful abilities |

### Batch 11

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| Khwmon.sys | `005e49b1f201461f067b093ef0d8d500` | Detected | This driver has powerful abilities |
| KmWpsMs.sys | `0c488b536a5df62166894d1e89b39c9a` | Detected | This driver has powerful abilities |
| IUForceDelete.sys | `354454ae9d36c3fb06c8a0e2addcac74` | Detected | This driver has powerful abilities |
| inetcache.sys | `3c18a7e1d5d04e5d89770ffa0be0e32e` | Detected | This driver has powerful abilities |
| ImmunetUtilDriver.sys | `413184d2547bba85b13b943df8200a81` | Detected | This driver has powerful abilities |
| iOCdrv.sys | `4b1d81db39537320eb823f5b4f2489e2` | Detected | This driver has powerful abilities |
| HWAuidoOs2Ec.sys | `79003b510f38ce1ab64e4bfb5e202ba4` | Detected | This driver has powerful abilities |
| HWAuidoOs2Ec.sys | `86a55adf4bfd51d90371764dcc7b7d93` | Detected | This driver has powerful abilities |
| l1malwarebits.sys | `b3ce4e620e0e7c45f84000c5eac2a8e9` | Detected | This driver has powerful abilities |
| ipctype.sys | `c8f6cd1c989f364f126e6855f1178704` | Detected | This driver has powerful abilities |
| iobios64.sys | `d49368296a3cd000ec0cea88c4bf7edd` | Detected | This driver has powerful abilities |
| IoManager.sys | `e100351d149ad783e54fa99bb3391c1a` | Detected | This driver has powerful abilities |
| Kinkajou.sys | `eb59b40453b7d61b14559155c176e527` | Detected | This driver has powerful abilities |
| HWAuidoOs2Ec.sys | `eef8a950952696b018aa9c6da2f5d7ad` | Detected | This driver has powerful abilities |
| HWAuidoOs2Ec.sys | `f76031d7790ed141be89fb1da288cbb3` | Detected | This driver has powerful abilities |

### Batch 12

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| mtxmem.sys | `0b664978b24775689f8bc1afc86e05da` | Detected | This driver has powerful abilities |
| Lallamon.sys | `0f5f7fbde32b64ae67dbd74d7524f12b` | Detected | This driver has powerful abilities |
| OAToolx64.sys | `48342338a7d5a3a133bb2a565e2b15a2` | Detected | This driver has powerful abilities |
| lsigetwin_SliffDriver.sys | `49886067cd4221b0b8640cff66157c94` | Detected | This driver has powerful abilities |
| Novawave_Novabench_NovabenchDriverWin10.sys | `7e08e027983e7401d837d44ff7f4ddf4` | Detected | This driver has powerful abilities |
| mst.sys | `84c230b35f5c8e2a075362277c513a94` | Detected | This driver has powerful abilities |
| NPR0.sys | `85e702c8d8de0d489f7cf61691f2ce42` | Detected | This driver has powerful abilities |
| nxeng.sys | `8886bdebbc33f3a8830f38065e7f7e40` | Detected | This driver has powerful abilities |
| Mnemosyne.sys | `955dc6b491f3270f49a2b2e24970b30d` | Detected | This driver has powerful abilities |
| NetworkLocker_x64.sys | `a982993a68f4aa8789386cedcc1e5b03` | Detected | This driver has powerful abilities |
| MemCtl.sys | `bc19a1a76e61bd56544c0e82c8a99979` | Detected | This driver has powerful abilities |
| mtxC9CB.sys | `e0efe6ca3af0eddd2ea34899206dc989` | Detected | This driver has powerful abilities |

### Batch 13

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| p2KGhmzsARY1.sys | `1265a42ceab0418f2371e0f3e72c9b39` | Detected | This driver has powerful abilities |
| SparkIO.sys | `3b24f7363ffb33d1ced37a99da67c7ad` | Detected | This driver has powerful abilities |
| srswdrv.sys | `4aa226d5b771edc1109c469a76bd38b2` | Detected | This driver has powerful abilities |
| SONiXDDRx64.sys | `5045d10b6d47f3b0d35f0489c05b9a02` | Detected | This driver has powerful abilities |
| PMAD.sys | `53974a34efe846f62c0a192f9673b1f9` | Detected | This driver has powerful abilities |
| RtsTpx.sys | `57d874a13a40c58ade544c273543ecfb` | Detected | This driver has powerful abilities |
| sdrv_win_sliff.sys | `67da2461cf1299dcc6a42f531f370024` | Detected | This driver has powerful abilities |
| SIOCTL.sys | `6ffd62ce4d143451a9ad3bb2af374b55` | Detected | This driver has powerful abilities |
| Realtime Driver.sys | `8bc5c3a6284e0e46ad37408e622e47ae` | Detected | This driver has powerful abilities |
| ppa_x64.sys, wdisvhost.sys | `9851c3d7aee98aa0d712c50e9ca20eb9` | Detected | This driver has powerful abilities |
| portwell.sys | `a93b28348e04109cc186b985c9308295` | Detected | This driver has powerful abilities |
| signeddrv.sys | `e052ac7d39d07f6657cf049aae0c5b60` | Detected | This driver has powerful abilities |

### Batch 14

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| AdvCare.sys | `25b14ddbce32c0fd3ce53ac82145e257` | Detected | This driver has powerful abilities |
| Windows_CPU_Temperature_Component.sys | `3215e7615124e528f039bc02872789e9` | Detected | This driver has powerful abilities |
| watabe.sys | `3d47b72711f29447c0105e6617e849d9` | Detected | This driver has powerful abilities |
| SysInfoX64.sys | `44fa80e2e754e679bdefccc8eb3d7a21` | Detected | This driver has powerful abilities |
| whql.sys | `5ea6bc6b8a59d98338b8d94748491838` | Detected | This driver has powerful abilities |
| Windows-Memory-Informer.sys | `6a978194ee4214b2410f70862663d977` | Detected | This driver has powerful abilities |
| SvIoCtrlx64.sys | `6fb3c8ef22bbf968965b2cf12d4e5542` | Detected | This driver has powerful abilities |
| Windows_CPU_Temperature_Component.sys | `877227519255e3dce43b479651242875` | Detected | This driver has powerful abilities |
| ppa_x64.sys, wdisvhost.sys | `9851c3d7aee98aa0d712c50e9ca20eb9` | Detected | This driver has powerful abilities |
| SysFile_X64.sys | `9ddff9a4ec7e38e4e05fd16e2b1037ff` | Detected | This driver has powerful abilities |
| TBT_Force_Power_Control_Access64.sys | `a4de3d1854ba9b8e77b2324c52887a2c` | Detected | This driver has powerful abilities |
| UDDB2B6.sys | `d4320487bf3021f2f2afcfc43d652a69` | Detected | This driver has powerful abilities |
| XLHA.sys | `ec7f14be325648533fc04aff9da8635f` | Detected | This driver has powerful abilities |

### Batch 15

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| PoisonX.sys | `017c0af0e7a0d20435698be60551c3f5` | Detected | This driver has powerful abilities |
| PoisonX.sys | `07e9f0b8627a95960e79e930fb099e84` | Detected | This driver has powerful abilities |
| WDTKernel.sys | `1055e17ed942357c832a7dfd68861e7d` | Detected | This driver has powerful abilities |
| TRIXX.sys | `132006f1712896a68dc5d4ef9f8891b2` | Detected | This driver has powerful abilities |
| PoisonX.sys | `1a5820c57cbb62031ae62aa89c13e9e0` | Detected | This driver has powerful abilities |
| PoisonX.sys | `1bfb3817e672bad6597fe19c6ad60198` | Detected | This driver has powerful abilities |
| ArgusMonitor.sys | `2b4c57b09ffd3bedfe33416eb78fddee` | Detected | This driver has powerful abilities |
| PoisonX.sys | `2cc835399634d1f8f50e465201bfd877` | Detected | This driver has powerful abilities |
| PoisonX.sys | `329d497d5f043386395c37f12278bf37` | Detected | This driver has powerful abilities |
| PoisonX.sys | `32c707dbe33860cca0f99d1b4ba1de6f` | Detected | This driver has powerful abilities |
| WDTKernel.sys | `3a00cd7cb37b2b4bfaa9e7715fdd13d5` | Detected | This driver has powerful abilities |
| PoisonX.sys | `3c8b012b840b03ae3cff564e35122dcf` | Detected | This driver has powerful abilities |
| DsArk64.sys | `3d35317f967464aa670a52d3d632cd32` | Detected | This driver has powerful abilities |
| nipalk.sys | `484758b8103a25b25e0d8fe656fd1238` | Detected | This driver has powerful abilities |
| TcIo.sys | `508fce0a671bdd7f157c3f456bb7d33e` | Detected | This driver has powerful abilities |
| PoisonX.sys | `560989542e657f995ef0560ef7bba355` | Detected | This driver has powerful abilities |
| DsArk64.sys | `5c586f9912585f5f3138b12b4f8d38e4` | Detected | This driver has powerful abilities |
| PoisonX.sys | `5cceaa1cec420174ec9ec5d63c4ccfc6` | Detected | This driver has powerful abilities |
| PoisonX.sys | `61c06b9796fa249cb83217cbe776fab5` | Detected | This driver has powerful abilities |
| cpqsysio64.sys | `710a33afa08c0a5f43bb77055a3d4240` | Detected | This driver has powerful abilities |
| Astra64.sys | `748b2514db1438fe16a2ddb56bfcf011` | Detected | This driver has powerful abilities |
| CardIo64.sys | `8dc4fc2f7b2ab7c22aab5a71c90c5f1b` | Detected | This driver has powerful abilities |
| DsArk64.sys | `98df4e7708fa2fd92a01c89ddd043d5e` | Detected | This driver has powerful abilities |
| PoisonX.sys | `9ead2939aa5b9464f61c81010c719ea0` | Detected | This driver has powerful abilities |
| nipalk.sys | `a2aa28c34f463e231af56226f1aaea5d` | Detected | This driver has powerful abilities |
| PoisonX.sys | `a3838b29ae8bb70e17770dd40f17f731` | Detected | This driver has powerful abilities |
| TcIo.sys | `aae460e5be936aeb0e79317927d79ca0` | Detected | This driver has powerful abilities |
| PoisonX.sys | `ab62fdf30dcea2ee9b82fd50cdd6a2e5` | Detected | This driver has powerful abilities |
| DsArk64.sys | `b4b6aaa2ee1cc344b7c6752778a279e5` | Detected | This driver has powerful abilities |
| kdhacker64_ev.sys | `ba3cd54ee9e5bde6f4155348e8c6e31a` | Detected | This driver has powerful abilities |
| PoisonX.sys | `beb50004be24e5b536c1eb8123568fcc` | Detected | This driver has powerful abilities |
| PoisonX.sys | `c7c85a843138d250e29abc52ef5f09cd` | Detected | This driver has powerful abilities |
| cpqsysio64.sys | `cb7bc352e0a7531faec48de1dbd8a9a1` | Detected | This driver has powerful abilities |
| PoisonX.sys | `cbf2368a99800ef253c66082dbf3d05b` | Detected | This driver has powerful abilities |
| TRIXX.sys | `d2070f9c767ddb80bc8b61c15933de32` | Detected | This driver has powerful abilities |
| TRIXX.sys | `e0bbbff8573de4305a653aa83066068b` | Detected | This driver has powerful abilities |
| PoisonX.sys | `e4704b728eb6daeeb780688786303c4f` | Detected | This driver has powerful abilities |
| PoisonX.sys | `f1284aeb27c65ee78c05e57445d1fa41` | Detected | This driver has powerful abilities |

### Batch 16

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| rspot.sys | `054a32d6033b1744dca7f49b2e466ea2` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `057ec65bac5e786affeb97c0a0d1db15` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `0b0447072ada1636a14087574a512c82` | Detected | This driver has powerful abilities |
| thelper.sys | `0f5b41e746b09c740e57c0262edbd140` | Detected | This driver has powerful abilities |
| dpmemio.sys | `1176d570c2c1af00f92feef45cea1614` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `19c0c18384d6a6d65462be891692df9c` | Detected | This driver has powerful abilities |
| STProcessMonitor.sys | `485a04675df7cf40a8865706e003eb25` | Detected | This driver has powerful abilities |
| DriversCloud_amd64.sys | `49d1002443655bc63b8d49fef0b584fd` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `546b6f66c3ba0115ab13233e2504bd38` | Detected | This driver has powerful abilities |
| STProcessMonitor.sys | `5761bd63da03686fc480245da7bd1e9f` | Detected | This driver has powerful abilities |
| shimano32.sys | `6a4cced9a784369f50e618d85a16d234` | Detected | This driver has powerful abilities |
| CorMem.sys | `78fb9882e498d964f42169ce511f07fc` | Detected | This driver has powerful abilities |
| dpmemio.sys | `81317f20d85addb0407e5f5c15095a53` | Detected | This driver has powerful abilities |
| SIVX64.sys | `81d040540015fe998a4cc4bf9a4e8598` | Detected | This driver has powerful abilities |
| HwRwDrv.sys | `a2b2cacd5ab0e553d9b3d359564014dc` | Detected | This driver has powerful abilities |
| KslD.sys | `b316425d6f200244a25bd7b9998d9c43` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `b96d75a000367c200958089728fc5cb8` | Detected | This driver has powerful abilities |
| athpexnt.sys | `bf77a19e1396d6d36e32ff8d23eb5d3f` | Detected | This driver has powerful abilities |
| shimano32.sys | `c047c92696e5cef5485a22df97e6646e` | **Unsuccessful** | No warning signs found |
| HwRwDrv.sys | `dbc415304403be25ac83047c170b0ec2` | Detected | This driver has powerful abilities |
| PDFWKRNL.sys | `f0db5af13c457a299a64cf524c64b042` | Detected | This driver has powerful abilities |

### Batch 17

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| 927e3aef03a8355d236230cace376b3023480a40c5ac08453c07dab343dd1f11 | `13ab592c51354e97611b4a77859f3ce7` | Detected | This driver has powerful abilities |
| tm_filter.sys | `3f9829071109fc051bd7f6b01a35ed46` | Detected | This driver has powerful abilities |
| cyvrlpc.sys | `43e12d7695fb568b5fce049341ae9175` | Detected | This driver has powerful abilities |
| amsdk.sys | `47960eb7affa4987ebed6193b0a636b9` | Detected | This driver has powerful abilities |
| BdApiUtil64.sys | `5f8df2c0389ead04ce2e69d632edcdbd` | Detected | This driver has powerful abilities |
| wamsdk.sys | `68def3004db45cb974e789241472fd59` | Detected | This driver has powerful abilities |
| ksapi.sys | `6d5fbbb446b119cb151c97b8e16be822` | Detected | This driver has powerful abilities |
| CSAgent.sys | `6d6dfb7a684f7374656aea13ad764e90` | Detected | This driver has powerful abilities |
| NSecKrnl.sys | `80961850786d6531f075b8a6f9a756ad` | Detected | This driver has powerful abilities |
| CSAgent.sys | `84414d0f2ab10d509580dd84d24e6708` | Detected | This driver has powerful abilities |
| CSAgent.sys | `988d7cdc386b2731acc86bbc883e5f31` | **Unsuccessful** | This file looks damaged |
| K7RKScan.sys | `9b04a93e05ccff94667f04bffa7af600` | Detected | This driver has powerful abilities |
| ksapi.sys | `a7681a49d1ac6efb31409f17a7011a8b` | Detected | This driver has powerful abilities |
| wamsdk.sys | `b6b51508ad6f462c45fe102c85d246c8` | Detected | This driver has powerful abilities |
| BdApiUtil64.sys | `ced47b89212f3260ebeb41682a4b95ec` | Detected | This driver has powerful abilities |
| K7RKScan.sys | `d690827cdb58631444dfd8607d99b9c1` | Detected | This driver has powerful abilities |
| tm_filter.sys | `d8d1c6cd663c9c5a457d8147e10c4e64` | Detected | This driver has powerful abilities |
| amsdk.sys | `eb525d99a31eb4fff09814e83593a494` | Detected | This driver has powerful abilities |

### Batch 18

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| vsdatant.sys | `190fe0ce4d43ad8eed97aaa68827e2c6` | Detected | This driver has powerful abilities |
| isodrivep64.sys | `1c9c646cf39c9e3ecd0e061bf5f21551` | **Unsuccessful** | This file looks damaged |
| BioNTdrv.sys | `414904e1562e3fd9ea5d9539989b3f03` | Detected | This driver has powerful abilities |
| BioNTdrv.sys | `42e7463e46255bf19b9b540d65ed304c` | Detected | This driver has powerful abilities |
| BioNTdrv.sys | `525ef6014f0ef20e44fe47c1d9980b69` | Detected | This driver has powerful abilities |
| ACPIx86.sys | `608f9ef01086e9a8bdb373925a878c3a` | Detected | This driver has powerful abilities |
| throttlestop.sys | `6bc8e3505d9f51368ddf323acb6abc49` | Detected | This driver has powerful abilities |
| dellinstrumentation.sys | `6f922907381ce439790ddf9132f23d74` | Detected | This driver has powerful abilities |
| SmSerl64.sys | `7ae8bca90539ecbde87ac45ba1436be3` | Detected | This driver has powerful abilities |
| AccelLid.sys | `887e6502a420acb183342c60c396b0e3` | Detected | This driver has powerful abilities |
| probmon.sys | `8c8c93a6b6c6d6e632a54877fc1a209e` | Detected | This driver has powerful abilities |
| isodrivep64.sys | `9085c848e3b632fdc01cf64d95d3e0fc` | Detected | This driver has powerful abilities |
| 8492937_2_Driver.sys | `aa2be4dc59afe5a8433882bc29429139` | Detected | This driver has powerful abilities |
| TPwSav.sys | `b0caa4f3ac2841be683933a6af9bee0e` | Detected | This driver has powerful abilities |
| BioNTdrv.sys | `bee39ff7c8be071f14d1285596e6c34b` | Detected | This driver has powerful abilities |
| BioNTdrv.sys | `d2fdad79aa8fc5c66687dc8516cab756` | Detected | This driver has powerful abilities |
| BioNTdrv.sys | `ef32d203a12462403c205b39eb4eef5b` | Detected | This driver has powerful abilities |

### Batch 19

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| TSDRVX64.sys | `0412e9fd6ff7d41f599e878b22b8a9b7` | Detected | This driver has powerful abilities |
| TSDRVX64.sys | `099b9428dd0f854dad836d18e2091e5f` | Detected | This driver has powerful abilities |
| ProcObsrvesx.sys | `10dd681f56cfbb329c7f470ebb9f4b31` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `12e1825a3d65c0ba409dac61ac84469d` | Detected | This driver has powerful abilities |
| pxitrig64.sys | `1ed1fe48caba92583b9ceef503af330f` | Detected | This driver has powerful abilities |
| psmounterex.sys | `2a9cf32ba325f394ae1cfb1e70f38b6e` | Detected | This driver has powerful abilities |
| wsftprm.sys | `2f4b5a0d98bc4e5616f2dd04337ae674` | Detected | This driver has powerful abilities |
| hw.sys | `3247014ba35d406475311a2eab0c4657` | Detected | This driver has powerful abilities |
| hw.sys | `376b1e8957227a3639ec1482900d9b97` | Detected | This driver has powerful abilities |
| HW.sys, hw.sys | `3cf7a55ec897cc938aebb8161cb8e74f` | Detected | This driver has powerful abilities |
| hw.sys | `45c2d133d41d2732f3653ed615a745c8` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `4f4b41628f7685fec956017686c9ed35` | Detected | This driver has powerful abilities |
| wsftprm.sys | `521f17a8b04bffb3ad5130fb24a8c372` | Detected | This driver has powerful abilities |
| tboflhelper.sys | `6d810fbf251792ec3bfb5aeef2462914` | Detected | This driver has powerful abilities |
| jnprva.sys | `7da16447a3d200c8c3ed056828a62e1e` | Detected | This driver has powerful abilities |
| hw.sys | `9347fbeeaf917fc4a1d64a0b4d61187a` | Detected | This driver has powerful abilities |
| SeasunProtect.sys | `a360ec883ef5383157080b2e185802ef` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `b7b961e5052519435626a417cf612b97` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `ca6367efbebda8123aa7bdaa8f38dff7` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `ceb08040c76342faa29d85c275349302` | Detected | This driver has powerful abilities |
| ampa.sys | `d0c50c113fe59c21ad59932e6b9c202f` | Detected | This driver has powerful abilities |
| ViveRRAudio.sys | `e548fef8b4c41ee672482dcc1af31aef` | Detected | This driver has powerful abilities |
| ADRMDRVSYS.sys | `eceb8140cc29d5348bcff3bb78f8d1d4` | Detected | This driver has powerful abilities |

### Batch 20

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| filwfp.sys | `09a85a7798059699231c111176a56a16` | Detected | This driver has powerful abilities |
| RtsUer.sys | `11966f98a92e039f1d14689538cccd99` | Detected | This driver has powerful abilities |
| Chaos-Rootkit.sys | `443e8d915c04c370b7c31bb5f11ebab7` | Detected | This driver has powerful abilities |
| filnk.sys | `4b22e494ad2ac90c42f02dcca0328b7c` | Detected | This driver has powerful abilities |
| TfSysMon.sys | `761f2e2b759389a472bd3d94141742b9` | Detected | This driver has powerful abilities |
| RtsPer.sys | `807a860e330865e932e17b8a699ff5ea` | **Unsuccessful** | We can't look inside this driver |
| Chaos-Rootkit.sys | `9532893c1d358188d66b0d7b0784bb6b` | Detected | This driver has powerful abilities |
| GPU-Z.sys | `96e7f6770e12dd05a8ecf7b5d5dcd2fd` | Detected | This driver has powerful abilities |
| wnbios.sys | `a55bcd596643362ddb2ee558aa238baf` | Detected | This driver has powerful abilities |
| fildds.sys | `afdb17f38361130453ea1098c7ddb754` | Detected | This driver has powerful abilities |
| TfSysMon.sys | `b4eaacce30f51eaf2a36cea680b45a66` | Detected | This driver has powerful abilities |
| Afd.sys | `d9afa784f62d5a2c282074c90f220e35` | Detected | This driver has powerful abilities |
| Afd.sys | `e2db558c3996bb34fbf21017f0ce5591` | Detected | This driver has powerful abilities |
| CSC.sys | `e7a3db3fe70e8b0c4aaa1c5e9de8da5a` | Detected | This driver has powerful abilities |
| ACE-BASE.sys | `e8f177545acc656c837b74102cd76527` | Detected | This driver has powerful abilities |

### Batch 21

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| ComputerZ.Sys | `006d9d615cdcc105f642ab599b66f94e` | Detected | This driver has powerful abilities |
| dellbios.sys | `0215d0681979987fe908fb19dab83399` | Detected | This driver has powerful abilities |
| AODDriver.sys | `03c9d5f24fd65ad57de2d8a2c7960a70` | Detected | This driver has powerful abilities |
| atlAccess.sys | `08001b0cdb0946433366032827d7a187` | Detected | This driver has powerful abilities |
| avalueio.sys | `09b3d078ffa3b4ed0ad2e477a2ee341f` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `0ac31915ec9a6b7d4d4bba8fe6d60ff7` | Detected | This driver has powerful abilities |
| AODDriver.sys | `0ad87bba19f0b71ccb2d32239abd49ec` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `0cd2504a2e0a8ad81d9a3a6a1fad7306` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `0d123be07e2dfd2b2ade49ad2a905a5b` | Detected | This driver has powerful abilities |
| truesight.sys | `0d5a09b08568760ae85a801fcbc0f83d` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `0e2fc7e7f85c980eb698b9e468c20366` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `0fbf893691a376b168d8cdf427b89945` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `159f89d9870e208abd8b912c3d1d3ae9` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `15dd3ef7df34f9b464e9b38c2deb0793` | Detected | This driver has powerful abilities |
| dellbios.sys | `16a8e8437b94d6207af2f25fd4801b6d` | Detected | This driver has powerful abilities |
| dellbios.sys | `1a5a95d6bedbe29e5acf5eb6a727c634` | Detected | This driver has powerful abilities |
| AODDriver.sys | `1a6e12c2d11e208bdf72a8962120fae7` | Detected | This driver has powerful abilities |
| avalueio.sys | `1da1cfe6aa15325c9ecf8f8c9b2cd12d` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `1f01257d9730f805b2a1d69099ef891d` | Detected | This driver has powerful abilities |
| AODDriver.sys | `21ca6a013a75fcf6f930d4b08803973a` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `2399e6f7f868d05623be03a616b4811e` | Detected | This driver has powerful abilities |
| CP2X72C.SYS | `2601cf769ad6ffee727997679693f774` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `2751c7fd7f09479fa2b15168695adebc` | Detected | This driver has powerful abilities |
| DcProtect.sys | `2ab9f5a66d75adb01171bb04ab4380f2` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `2c47725db0c5eb5c2ecc32ff208bceb6` | Detected | This driver has powerful abilities |
| DcProtect.sys | `2c957aa79231fad8e221e035db6d0d81` | Detected | This driver has powerful abilities |
| dellbios.sys | `2d64d681d79e0d26650928259530c075` | Detected | This driver has powerful abilities |
| AODDriver.sys | `2faa725dd9bb22b2100e3010f8a72182` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `35493772986f610753be29121cd68234` | Detected | This driver has powerful abilities |
| ecsiodriverx64.sys | `3a1ba5cd653a9ddce30c58e7c8ae28ae` | Detected | This driver has powerful abilities |
| DcProtect.sys | `3e9ee8418f22a8ae0e2bf6ff293988fa` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `3f29f651a3c4ff5ce16d61deccf46618` | Detected | This driver has powerful abilities |
| AODDriver.sys | `43ed1d08c19626688db34f63e55114fb` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `4429f85e2415742c7cf8c9f54905c4b9` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `44499d3cab387aa78a4a6eca2ac181fb` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `4ecfb46fcdce95623f994bd29bbe59cb` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `4f963d716a60737e5b59299f00daf285` | Detected | This driver has powerful abilities |
| dellbios.sys | `51c233297c3aa16c4222e35ded1139b6` | Detected | This driver has powerful abilities |
| truesight.sys | `531121e7ed50084b493a69f8f8a7a927` | Detected | This driver has powerful abilities |
| DcProtect.sys | `53f103e490bc11624ef6a51a6d3bdc05` | Detected | This driver has powerful abilities |
| DcProtect.sys | `563b33cfc3c815feff659caaa94edc33` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `5b6c21e8366220f7511e6904ffeeced9` | Detected | This driver has powerful abilities |
| AODDriver.sys | `5bd30b502168013c9ea03a5c2f1c9776` | Detected | This driver has powerful abilities |
| FH-EtherCAT_DIO.sys | `5c55fcfe39336de769bfa258ab4c901d` | Detected | This driver has powerful abilities |
| AODDriver.sys | `5f44a01ccc530b34051b9d0ccb5bb842` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `5fade7137c14a94b323f3b7886fba2a9` | Detected | This driver has powerful abilities |
| dellbios.sys | `637cf50b06bc53deae846b252d56bbdc` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `637f2708da54e792c27f1141d5bb09cd` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `639252292bb40b3f10f8a6842aee3cd4` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `65ad6a7c43f8d566afd5676f9447b6c1` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `6ba221afb17342a3c81245a4958516a2` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `6e1faeee0ebfcb384208772410fe1e86` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `7671bbf15b7a8c8f59a0c42a1765136a` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `7c983b4e66c4697ad3ce7efc9166b505` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `7d87a9c54e49943bf18574c6f02788ee` | Detected | This driver has powerful abilities |
| msr.sys | `808d2bcad62afa82a2b4fdd0fec6d9c6` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `88aada8325a3659736b3a7201c825664` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `88d2143ae62878dada3aa0a6d8f7cea8` | Detected | This driver has powerful abilities |
| dellbios.sys | `8a70921638ff82bb924456deadcd20e6` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `8a973be665923e9708974e72228f9805` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `931d4f01b5a88027ef86437f1b862000` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `94d45bb36b13f4e936badb382fc133fe` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `a71020c6d6d42c5000e9993425247e06` | Detected | This driver has powerful abilities |
| cg6kwin2k.sys | `a82109dc70202686416ba5fdefe667f5` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `aa2ef08d48b66bd814280976614468a7` | Detected | This driver has powerful abilities |
| CP2X72C.SYS | `ad612a7eb913b5f7d25703cd44953c35` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `b3f132ce34207b7be899f4978276b66d` | Detected | This driver has powerful abilities |
| AODDriver.sys | `b934322c68c30dceca96c0274a51f7b0` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `bdfe1f0346c066971e1f3d96f7fdaa2c` | Detected | This driver has powerful abilities |
| dellbios.sys | `c04a5cdcb446dc708d9302be4e91e46d` | Detected | This driver has powerful abilities |
| DcProtect.sys | `c28b4a60ebd4b8c12861829cc13aa6ff` | Detected | This driver has powerful abilities |
| dellbios.sys | `c37b575c3a96b9788c26cefcf43f3542` | Detected | This driver has powerful abilities |
| DcProtect.sys | `c52dce2bee8ec88748411e470ff531f6` | Detected | This driver has powerful abilities |
| AODDriver.sys | `c5b8e612360277ac70aa328432a99fd6` | Detected | This driver has powerful abilities |
| CP2X72C.SYS | `c8d3784a3ab7a04ad34ea0aba32289ca` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `ca7b41ce335051bf9dd7fa4a55581296` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `cb0c5d3639fcd810cde94b7b990aa51c` | Detected | This driver has powerful abilities |
| AODDriver.sys | `cd1c8a66e885b7a8b464094395566a46` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `ce952204558ea66ec1a9632dcbdde8bd` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `d76b56b79b1c95e8dcd7ee88cb0d25ab` | Detected | This driver has powerful abilities |
| msr.sys | `d90251456195433abcb63ff579a8dda8` | Detected | This driver has powerful abilities |
| DcProtect.sys | `d90cdd8f2826e5ea3faf8e258f20dc40` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `dab9142dc12480bb39f25c9911df6c6c` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `dbde0572d702d0a05c0d509d5624a4d7` | Detected | This driver has powerful abilities |
| CP2X72C.SYS | `de2aac9468158c73880e31509924d7e0` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `e0528f756bbb2ab83c60f9fd6f541e42` | Detected | This driver has powerful abilities |
| cg6kwin2k.sys | `e3d290406de40c32095bd76dc88179fb` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `e432956d19714c65723f9c407ffea0c5` | Detected | This driver has powerful abilities |
| CP2X72C.SYS | `e98f4cc2cbf9ec23fd84da30c0625884` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `eaec88a63db9cf9cee53471263afe6fb` | Detected | This driver has powerful abilities |
| FH-EtherCAT_DIO.sys | `eb0a8eeb444033ebf9b4b304f114f2c8` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `ee3b74cdfed959782dff84153e3d5a6e` | Detected | This driver has powerful abilities |
| AODDriver.sys | `f160ecce1500a5a5877c123584e86b17` | Detected | This driver has powerful abilities |
| ecsiodriverx64.sys | `f34489c0f0d0a16b4db8a17281b57eba` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `f3f5c518bc3715492cb0b7c59e94c357` | Detected | This driver has powerful abilities |
| dellbios.sys | `f4a31e08f89e5f002ef3cf7b1224af5f` | Detected | This driver has powerful abilities |
| truesight.sys | `f53fa44c7b591a2be105344790543369` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `f7745b42882dec947f6629ab9b7c39b7` | Detected | This driver has powerful abilities |
| ComputerZ.Sys | `fc90bcc43daa48882be359a17b71abf7` | Detected | This driver has powerful abilities |
| AODDriver.sys | `fe3fb6719e86481a3514ab9e00a55bcf` | Detected | This driver has powerful abilities |
| dellbios.sys | `fe937e1ed4c8f1d4eac12b065093ae63` | Detected | This driver has powerful abilities |

### Batch 22

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| kerneld.amd64 | `009876ab9cf3a3d4e3fc3afe13ae839e` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `0199a59af05d9986842ecbdee3884f0c` | Detected | This driver has powerful abilities |
| nvoclock.sys | `0291ced808eafe406d3d9b56d2fc0c26` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `03ca3b1cff154ab8855043abadd07956` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `048549f7e9978aff602a24dea98ee48a` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `05369fa594a033e48b7921018b3263fb` | Detected | This driver has powerful abilities |
| nvoclock.sys | `06ffbb2cbf5ac9ef95773b4f5c4c896a` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `09e77d71d626574e6142894caca6e6dd` | Detected | This driver has powerful abilities |
| phymem_ext64.sys | `0c55128c301921ce71991a6d546756ad` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `0c7f66cd219817eaab41f36d4bc0d4cd` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `0ec31f45e2e698a83131b4443f9a6dd7` | Detected | This driver has powerful abilities |
| nvoclock.sys | `1033f0849180aac4b101a914bc8c53b4` | Detected | This driver has powerful abilities |
| rtif.sys | `112b4a6d8c205c1287c66ad0009c3226` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `13a2b915f6d93e52505656773d53096f` | Detected | This driver has powerful abilities |
| GEDevDrv.SYS | `1793e1d4247b29313325d1462dec81e2` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `17c7bcae7ebabb95af2f7c91b19c361c` | Detected | This driver has powerful abilities |
| hwdetectng.sys | `17fe96af33f1fe475957689aeb5f816e` | Detected | This driver has powerful abilities |
| rtif.sys | `1873a2ce2df273d409c47094bc269285` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `192519661fe6d132f233d0355c3f4a6d` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `198b723e13a270bb664dcb9fb6ed42e6` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `1ad400766530669d14a077514599e7f3` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `1caf5070493459ba029d988dbb2c7422` | Detected | This driver has powerful abilities |
| nvoclock.sys | `241a095631570a9cef4f126c87605c60` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `24589081b827989b52d954dcd88035d0` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `2580fb4131353ec417b0df59811f705c` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `25ede0fd525a30d31998ea62876961ec` | Detected | This driver has powerful abilities |
| hwdetectng.sys | `2a5fb925125af951bd76c00579d61666` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `2b6a17ec50d3a21e030ed78f7acbd2af` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `2d854c6772f0daa8d1fde4168d26c36b` | Detected | This driver has powerful abilities |
| nvoclock.sys | `2e492f14a1087374368562d01cd609aa` | Detected | This driver has powerful abilities |
| nvoclock.sys | `2eec12c17d6b8deeeac485f47131d150` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `30550db8f400b1e11593dffd644abb67` | Detected | This driver has powerful abilities |
| GEDevDrv.SYS | `328a2cb2da464b0c2beb898ff9ae9f3a` | Detected | This driver has powerful abilities |
| nvoclock.sys | `34e55ccceec34a8567c8b95d662ba886` | Detected | This driver has powerful abilities |
| rtif.sys | `35fbc4c04c31c1a40e666be6529c6321` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `397580c24c544d477688fcfca9c9b542` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `3af19d325f9dcdf360276ae5e7c136ea` | Detected | This driver has powerful abilities |
| GtcKmdfBs.sys | `449bb1c656fa30de7702f17e35b11cd3` | Detected | This driver has powerful abilities |
| GEDevDrv.SYS | `4514a0e8bcab7de4cff55999cdf00cd1` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `4a829b8cf1f8fdb69e1d58ae04e6106e` | Detected | This driver has powerful abilities |
| rtif.sys | `4b42a7a6327827a8dbdecf367832c0cd` | Detected | This driver has powerful abilities |
| GtcKmdfBs.sys | `4ec08e0bcdf3e880e7f5a7d78a73440c` | Detected | This driver has powerful abilities |
| nvoclock.sys | `546db985012d988e4482acfae4a935a8` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `55cd6b46ac25bbe01245f2270a0d6cb8` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `5bbe4e52bd33f1cdd4cf38c7c65f80ae` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `5bc9bb759e9e42f07a8dabca324a222a` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `5c5973d2caf86e96311f6399513ab8df` | Detected | This driver has powerful abilities |
| nvoclock.sys | `61d6b1c71ad94f8485e966bebc36d092` | Detected | This driver has powerful abilities |
| hwdetectng.sys | `62792c30836ae7861c3ca2409cd35c02` | Detected | This driver has powerful abilities |
| GEDevDrv.SYS | `62f8d7f884366df6100c7e892e3d70bf` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `648adec580746afbbf59904c1e150c73` | Detected | This driver has powerful abilities |
| rtif.sys | `6c5e50ef2069896f408cdaaddd307893` | Detected | This driver has powerful abilities |
| nvoclock.sys | `6cc3c3be2de12310a35a6ab2aed141d6` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `723381977ce7df57ec623db52b84f426` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `7575b35fee4ec8dbd0a61dbca3b972e3` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `7c887f2b1a56b84d86828529604957db` | Detected | This driver has powerful abilities |
| nvoclock.sys | `7f9128654c3def08c28e0e13efff0fee` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `7ffdd78d63ca7307a96843cfe806799e` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `8a212a246b3c41f3ddce5888aaaaacd6` | Detected | This driver has powerful abilities |
| nvoclock.sys | `8c1d181480796d7d3366a9381fd7782d` | Detected | This driver has powerful abilities |
| nvoclock.sys | `8cc5a4045a80a822cbc1e9eadff8e533` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `8f1255efd2ed0d3b03a02c6b236c06d6` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `8fcf90cb5f9cb7205c075c662720f762` | Detected | This driver has powerful abilities |
| nvoclock.sys | `96c5900331bd17344f338d006888bae5` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `96fb2101f85fa81871256107bdd25169` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `9988fc825675d4d3e2298537fc78e303` | Detected | This driver has powerful abilities |
| GtcKmdfBs.sys | `9993a2a45c745bb0139bf3e8decd626c` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `9b5533c4af38759d167d5399e83b475f` | Detected | This driver has powerful abilities |
| IoAccess.sys | `9c3c250646e11052b1e38500ee0e467b` | Detected | This driver has powerful abilities |
| nvoclock.sys | `9ce1b0e5cfa8223cec3be1c7616e9f63` | Detected | This driver has powerful abilities |
| nvoclock.sys | `9dd414590e695ea208139c23db8a5aa3` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `9fdcd543574a712a80d62da8bfd8331c` | Detected | This driver has powerful abilities |
| phymem_ext64.sys | `a125390293d50091b643cfa096c2148c` | Detected | This driver has powerful abilities |
| rtif.sys | `a15235fcec1c9b65d736661d4bec0d38` | Detected | This driver has powerful abilities |
| phymem_ext64.sys | `a664904f69756834049e9e272abb6fea` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `a730b97ab977aa444fa261902822a905` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `ab4656d1ec4d4cc83c76f639a5340e84` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `ac591a3b4df82a589edbb236263ec70a` | Detected | This driver has powerful abilities |
| phymem_ext64.sys | `affe4764d880e78b2afb2643b15b8d41` | Detected | This driver has powerful abilities |
| nvaudio.sys | `b2600502a5b962b8cdfac2ead24b17b4` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `b3d6378185356326fd8ee4329b0b7698` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `b41dcdb2e710dffba2d8ea1defb0f087` | Detected | This driver has powerful abilities |
| nvoclock.sys | `b5192270857c1f17f7290acbaadf097d` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `b62e2371158a082e239f5883bd6000d1` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `b9cf3294c13cdea624ab95ca3e2e483f` | Detected | This driver has powerful abilities |
| IoAccess.sys | `c15eb30e806ad5e771b23423fd2040b0` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `c552dae8eaadd708a38704e8d62cf64d` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `c9b046a6961957cc6c93a5192d3e61e3` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `cafbf85b902f189ba35f3d7823aad195` | Detected | This driver has powerful abilities |
| GtcKmdfBs.sys | `cc35379f0421b907004a9099611ee2cd` | Detected | This driver has powerful abilities |
| nvoclock.sys | `cceb3a7e3bd0203c807168b393a65a74` | Detected | This driver has powerful abilities |
| nvoclock.sys | `d1e57c74bafa56e8e2641290d153f4d2` | **Unsuccessful** | We could only check part of this driver |
| nvoclock.sys | `d396332f9d7b71c10b3b83da030690f0` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `d4a9f80ecb448da510e5bf82c4a699ee` | Detected | This driver has powerful abilities |
| nvoclock.sys | `de331f863627dc489f547725d7292bbd` | **Unsuccessful** | We could only check part of this driver |
| ngiodriver.sys | `dff6c75c9754a6be61a47a273364cdf7` | Detected | This driver has powerful abilities |
| GtcKmdfBs.sys | `e4ea7ebfa142d20a92fbe468a77eafa6` | Detected | This driver has powerful abilities |
| nvoclock.sys | `e84605c8e290de6b92ce81d2f6a175d2` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `e99e86480d4206beb898dda82b71ca44` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `eb7f6d01c97783013115ad1a2833401a` | Detected | This driver has powerful abilities |
| FPCIE2COM.sys | `ecccbf1e7c727f923c9d709707800e6c` | Detected | This driver has powerful abilities |
| nvoclock.sys | `eda6e97b453388bb51ce84b8a11d9d13` | Detected | This driver has powerful abilities |
| nvoclock.sys | `edfa69e9132a56778d6363cd41843893` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `ef18d594c862d6d3704b777fa3445ac2` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `ef1afb3a5ddad6795721f824690b4a69` | Detected | This driver has powerful abilities |
| nvoclock.sys | `efb4ed2040b9b3d408aab8dc15df5a06` | Detected | This driver has powerful abilities |
| kerneld.amd64 | `f0e21ababe63668fb3fbd02e90cd1fa9` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `f36b8094c2fbf57f99870bfaeeacb25c` | Detected | This driver has powerful abilities |
| RadHwMgr.sys | `f80ceb0dbb889663f0bee058b109ce0e` | Detected | This driver has powerful abilities |
| ngiodriver.sys | `fa0d1fca7c5b44ce3b799389434fcaa5` | Detected | This driver has powerful abilities |
| rtif.sys | `ff795e4f387c3e22291083b7d6b92ffb` | Detected | This driver has powerful abilities |

### Batch 23

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| stdcdrvws64.sys | `003dc41d148ec3286dc7df404ba3f2aa` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `0a4e6bd5cc2e9172e461408be47c3149` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `251e1ce4e8e9b9418830ed3dc8edd5e3` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `278761b706276f9b49e1e2fd21b9cb07` | Detected | This driver has powerful abilities |
| sepdrv3_1.sys | `29b1ddc69e89b160cc3722e5e0738fd8` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `2a8662e91a51d8e04a94fa580c7d3828` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `2b653950483196f0d175ba6bc35f1125` | Detected | This driver has powerful abilities |
| SysInfoDetectorX64.sys | `33fc573c0e8bedfe3614e17219273429` | Detected | This driver has powerful abilities |
| SBIOSIO64.sys | `3c9c537167923723429c86ab38743e7d` | Detected | This driver has powerful abilities |
| rtport.sys | `3c9f9c1b802f66cf03cbe82dec2bd454` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `4124de3cb72f5dfd7288389862b03f2a` | Detected | This driver has powerful abilities |
| rtport.sys | `41ce6b172542a9a227e34a45881e1d2a` | Detected | This driver has powerful abilities |
| VdBSv64.sys | `4353b713487a2945b823423bbbf709bd` | Detected | This driver has powerful abilities |
| rtport.sys | `49832b4f726cdff825257bee33ad8451` | Detected | This driver has powerful abilities |
| rtport.sys | `4ca0dba9e224473d664c25e411f5a3bd` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `555446a3ca8d9237403471d4744e39f4` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `67b5b8607234bf63ce1e6a52b4a05f87` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `7314c2bc19c6608d511ef36e17a12c98` | Detected | This driver has powerful abilities |
| rtport.sys | `782f165b1d2db23f78e82fee0127cc14` | Detected | This driver has powerful abilities |
| WiRwaDrv.sys | `7be3a7a743f2013c3e90355219626c2c` | Detected | This driver has powerful abilities |
| rtport.sys | `843e39865b29bb3df825bd273f195a98` | Detected | This driver has powerful abilities |
| SBIOSIO64.sys | `942c6a8332d5dd06d8f4b2a9cb386ff4` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `97580157f65612f765f39af594b86697` | Detected | This driver has powerful abilities |
| tdeio64.sys | `97e90c869b5b0f493b833710931c39ed` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `9bcb97a1697a70f59405786759af63b8` | Detected | This driver has powerful abilities |
| sysconp.sys | `a2be99e4904264baa5649c4d4cd13a17` | Detected | This driver has powerful abilities |
| rtport.sys | `ab81264493c218a0e875a0d50104ac9f` | Detected | This driver has powerful abilities |
| SBIOSIO64.sys | `b7946feaeae34d51f045c4f986fa62ce` | Detected | This driver has powerful abilities |
| sysconp.sys | `bc1eeb4993a601e6f7776233028ac095` | Detected | This driver has powerful abilities |
| rtport.sys | `bc71da7c055e3172226090ba5d8e2248` | Detected | This driver has powerful abilities |
| SMARTEIO64.SYS | `bdd8dc8880dfbc19d729ca51071de288` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `c6b5a3ae07b165a6e5fff7e31ff91016` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `d6c2e061b21c32c585aca5f38335c21c` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `d7cf689e6c63d37bc071499f687300dd` | Detected | This driver has powerful abilities |
| stdcdrv64.sys | `d95c9a241e52b4f967fa4cdb7b99fc80` | Detected | This driver has powerful abilities |
| SBIOSIO64.sys | `d98d2f80b94f70780b46d1f079a38d93` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `dc9be271f403e2278071d6ece408ff28` | Detected | This driver has powerful abilities |
| tdeio64.sys | `f766a9bb7cd46ba8c871484058f908f0` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `fcc5de75c1837b631ed77ea4638704b9` | Detected | This driver has powerful abilities |
| TdkLib64.sys | `fdf975524d4cdb4f127d79aac571ae9e` | Detected | This driver has powerful abilities |

### Batch 24

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| iscflashx64.sys | `1aae4ad170471e4eab7d4b1de773e015` | Detected | This driver has powerful abilities |
| iscflashx64.sys | `1f8a9619ab644728ce4cf86f3ad879ea` | Detected | This driver has powerful abilities |
| BS_HWMIo64.sys | `338a98e1c27bc76f09331fcd7ae413a5` | Detected | This driver has powerful abilities |
| gpcidrv64.sys | `5d4df0bac74e9ac62af6bc99440b050b` | Detected | This driver has powerful abilities |
| BS_RCIO64.sys | `83f77a67e70733496fde17a1792fa33b` | Detected | This driver has powerful abilities |
| bs_hwmio64.sys | `8af49cbb873437aeacfbdbcf884f8ebe` | Detected | This driver has powerful abilities |
| AsmIo64.sys | `8f73c1c48ffddfca7d1a98faf83d18ff` | Detected | This driver has powerful abilities |
| AsrDrv.sys | `9c56e390589ceb75d773229567924dcd` | Detected | This driver has powerful abilities |
| Blackbone.sys | `a42d87de65d7136620b63d5c4ee017ea` | Detected | This driver has powerful abilities |
| AsrDrv.sys | `ab859723016484790c87b2218931d55f` | Detected | This driver has powerful abilities |
| BS_RCIO64.sys | `b10b210c5944965d0dc85e70a0b19a42` | Detected | This driver has powerful abilities |
| atomicredteamcapcom.sys | `ce59e4ab8405192dd47be9a762c197d8` | Detected | This driver has powerful abilities |
| AsrAutoChkUpdDrv_1_0_32.sys | `d9c24542dd04d2562ae9e050061cee1d` | Detected | This driver has powerful abilities |
| AsrDrv.sys | `dbdac970026703dfa5ccaf69b04086ec` | Detected | This driver has powerful abilities |
| AsrDrv.sys | `e4f8cab9d478d892ab076f182a951d0d` | Detected | This driver has powerful abilities |
| bs_rcio64.sys | `e9bb5b44d73669d74dcca8dbe64cc3d8` | Detected | This driver has powerful abilities |
| wsdkd.sys | `eff3a9cc3e99ef3ddae57df72807f0c7` | Detected | This driver has powerful abilities |
| asas.sys | `f5938db81d1e620b5c89ca0c5f157a33` | Detected | This driver has powerful abilities |
| fd3b7234419fafc9bdd533f48896ed73_b816c5cd.sys | `fd3b7234419fafc9bdd533f48896ed73` | Detected | This driver has powerful abilities |

### Batch 25

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| iobitunlocker.sys | `05ad4a6ef441e94acb1a1a9a11a26f3a` | Detected | This driver has powerful abilities |
| capcom2.sys | `1838e8ea8b471a6fc54a06e8a796b118` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `2293aa65ada1c1d15a1ffb596612aee3` | **Unsuccessful** | We can't look inside this driver |
| iobitunlocker.sys | `2391fb461b061d0e5fccb050d4af7941` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `2491a4ddb3f7a6688669831969b47669` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `28042093c08db49d0e0dc1903cf46907` | **Unsuccessful** | We can't look inside this driver |
| directio32_legacy.sys | `2da707d2fa073d60c4b069ce76a789ef` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `2f6cf948117cbd383315ebf070d27aa4` | Detected | This driver has powerful abilities |
| HWiNFO64I.SYS | `31e8d7b070dcc6cd92cec9d6d2254afe` | **Unsuccessful** | We can't look inside this driver |
| inpout32.sys | `381144bb812e0244ea8923814fda2949` | Detected | This driver has powerful abilities |
| DirectIo.sys | `392d7180653b0ca77a78bdf15953d865` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `3a3d54e49cae4b51f5231d3ae6724fcd` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `3a41edc1dda049a1b8aa411f728831e0` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `3b967b644881ccb5a95f06e903d8b218` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `47aa03a10ac3a407f8f30f1088edcbc9` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `49dbc80ecf8e331ff828b964e491621b` | **Unsuccessful** | We can't look inside this driver |
| Driver7.sys | `4ad13cdb6330cede4b2c4e1be3ee267f` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `501945a3f0055033edc64be09717eef2` | Detected | This driver has powerful abilities |
| directio64.sys | `5093f38d597532d59d4df9018056f0d1` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `52c7dac60d4b5c673441da38983df4ad` | **Unsuccessful** | We can't look inside this driver |
| directio64.sys | `537e2c3020b1d48b125da593e66508ec` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `57fdf2cc39a2865dd67dcf762d2c0b7f` | Detected | This driver has powerful abilities |
| DirectIo.sys | `590875a0b2eeb171403fc7d0f5110cb2` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `5cc5fc8ce149dca1d05fb47c0aec9497` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `67f6d2a931f194396bda9b05690008d2` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `6b5a579b2039eaa97b1694468dab2119` | **Unsuccessful** | We can't look inside this driver |
| directio.sys | `6ba44f6ab055d6827a3ba43b215a7e13` | Detected | This driver has powerful abilities |
| kdriver.sys | `70053ab9df31eb2dcd6f5b001386a8d2` | Detected | This driver has powerful abilities |
| DirectIo.sys | `7056549baa6da18910151b08121e2c94` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `724a9e06f0a846f2556f2e3edd251cc4` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `76c8d022c6788a3b29ebc19e8d7956c4` | **Unsuccessful** | We can't look inside this driver |
| directio64.sys | `76d1d4d285f74059f32b8ad19a146d0c` | Detected | This driver has powerful abilities |
| directio64.sys | `790ccca8341919bb8bb49262a21fca0e` | Detected | This driver has powerful abilities |
| directio64.sys | `7978d858168fadd05c17779da5f4695a` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `7ceb48348ecd008c97bb5f74bdbea843` | **Unsuccessful** | We can't look inside this driver |
| gametersafe.sys | `7d0b8d03f0c985e27e5dc7263fa3f0ae` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `848690ca707b4850c967e3217f285fcc` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `85def55323cfc4a04a270127a20f4d2c` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `8602bd2326f95beecf25fded10f5bc8a` | **Unsuccessful** | We can't look inside this driver |
| inpout32.sys | `892ba05649cfdc690bb66325c85d9c5c` | Detected | This driver has powerful abilities |
| jokercontroller.sys | `8b6fc18d944ae44403dd03a6c63b7fbb` | Detected | This driver has powerful abilities |
| directio64.sys | `8fbb1ffc6f13f9d5ee8480b36baffc52` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `98eaed36ba245047410a19c191cd1a69` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `9c14315e086882e89a01c9700c4b5530` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `a058cb2f78d6c44d26def1e264d67e78` | **Unsuccessful** | We can't look inside this driver |
| DirectIo.sys | `a17c403c4b74d4fa920c3887066daeb2` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `a57afed9703b5893fbfee5f9710b8aee` | **Unsuccessful** | We can't look inside this driver |
| DirectIo.sys | `a785b3bc4309d2eb111911c1b55e793f` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `a7c2bc345d60cddf2cf4f5dd416a127b` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `a8dd685a6afb748c9f487a139c9c367b` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `ad6ec006e29343c466f73bf47fe0caf3` | Detected | This driver has powerful abilities |
| directio64.sys | `afbb28a756e233d32e224a664763f79c` | Detected | This driver has powerful abilities |
| inpout32.sys | `b2aba4fa678c272ece36f928e5b81dd9` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `b2ada4eb20649839a54db078fa6bb1bd` | Detected | This driver has powerful abilities |
| directio64.sys | `b3424a229d845a88340045c29327c529` | Detected | This driver has powerful abilities |
| directio64.sys | `c4f5619ce04d4bee38024d08513c77fd` | Detected | This driver has powerful abilities |
| inpout32.sys | `d045c3499d42c257be2163b3f1f785fa` | Detected | This driver has powerful abilities |
| directio64.sys | `d660fc7255646d5014d45c3bca9c6e20` | Detected | This driver has powerful abilities |
| DirectIo.sys | `d77fb9fb256b0c2ec0258c39b80dc513` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `d7b749051da5fb4604f4141f19c47660` | Detected | This driver has powerful abilities |
| directio64.sys | `db6d09b6ea72411f715f3effe1b42ca7` | Detected | This driver has powerful abilities |
| DirectIo.sys | `e3fda6120dfa016a76d975fdab7954f6` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `e6ed15980616aa706bf85e6f256d2ebe` | Detected | This driver has powerful abilities |
| HWiNFO32.SYS | `ecbc7e628a7ea22a3b90d9b16a948707` | **Unsuccessful** | We can't look inside this driver |
| inpout32.sys | `f08ebaf4493e99f4f095a4f7696287d4` | Detected | This driver has powerful abilities |
| directio64.sys | `f41eea88057d3dd1a56027c4174eed22` | Detected | This driver has powerful abilities |
| iobitunlocker.sys | `f58e9309d8251a3010ee022aa5a6e377` | Detected | This driver has powerful abilities |

### Batch 26

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| Netfilter.sys | `0bd3b9f55a2d3a13f506d9d8b970e0de` | Detected | This driver has powerful abilities |
| netfilter2.sys | `0c1a4b584106cca4edce5d04c89eef67` | Detected | This driver has powerful abilities |
| nicm.sys | `0cd0fe9d16b62415b116686a2f414f8c` | Detected | This driver has powerful abilities |
| Netfilter.sys | `0e2d4679f68796e9dd0d663137cb9e12` | Detected | This driver has powerful abilities |
| nicm.sys | `0eb3dfeffb49d32310d96f3aa3e8ca61` | Detected | This driver has powerful abilities |
| netfilter2.sys | `14acd57bd9fa8093c46fdd5e9f271b70` | Detected | This driver has powerful abilities |
| netfilter2.sys | `15cfb6e9841d553926aace5114fa8475` | Detected | This driver has powerful abilities |
| NetFlt.sys | `165178829b5587a628977bfca6fd6900` | Detected | This driver has powerful abilities |
| netfilter2.sys | `173779a1a53b6ac06dcf045bc78eed62` | Detected | This driver has powerful abilities |
| Netfilter.sys | `1814c4b16c8c3e746a185daaa5099ebc` | Detected | This driver has powerful abilities |
| nicm.sys | `18b4bbeae6b07d2e21729b8698bbd25a` | Detected | This driver has powerful abilities |
| netfilter2.sys | `1b54c047e17f0319a6202b579a850c54` | Detected | This driver has powerful abilities |
| nvflash.sys | `1e1a3d43bd598b231207ff3e70f78454` | Detected | This driver has powerful abilities |
| Netfilter.sys | `1e9f5515bff6f29d06694be4cd95a21c` | Detected | This driver has powerful abilities |
| mhyprotrpg.sys | `214a9aba01ee1ba067b2feb382748c16` | Detected | This driver has powerful abilities |
| Netfilter.sys | `2ff65eaca2ace4d13d0c7db521120e51` | Detected | This driver has powerful abilities |
| netfilter2.sys | `303d0cc0864955eb20fe820104713d5f` | Detected | This driver has powerful abilities |
| netfilter2.sys | `305b05de211be69446444284923bd676` | Detected | This driver has powerful abilities |
| nvflash.sys | `3482acba11c71e45026747dbe366a7d9` | Detected | This driver has powerful abilities |
| netfilter2.sys | `3a53fe6598d2b9bc3b81d3dd6bc5d843` | Detected | This driver has powerful abilities |
| NICM.SYS | `3bf217f8ef018ca5ea20947bfdfc0a4d` | Detected | This driver has powerful abilities |
| Netfilter.sys | `3ce1153adde6ca1fa17679d9f00b4de0` | Detected | This driver has powerful abilities |
| netfilter2.sys | `3e5c04eced0e89aa8bfc279323c3544e` | Detected | This driver has powerful abilities |
| mhyprotect.sys | `3f79ea5d2bbd2023d2f3e47d531f0e33` | Detected | This driver has powerful abilities |
| LgDataCatcher.sys | `3f87df040c35ea45dfd4ae371b9641ae` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `3ff6facc1598bf73890da601a518081a` | Detected | This driver has powerful abilities |
| Netfilter.sys | `46e5dfe28aeccc39ea893975d54e3d3b` | Detected | This driver has powerful abilities |
| netfilter2.sys | `48357f3a359fa9c18f370f177c70298e` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `4972b9e4cd0a2cb8fc71ffc9cbcb8c01` | Detected | This driver has powerful abilities |
| Netfilter.sys | `4fbf95520d372ed081a16e1ccfb3c154` | Detected | This driver has powerful abilities |
| netfilter2.sys | `5035359be554444dde135903e4a07b28` | Detected | This driver has powerful abilities |
| NICM.SYS | `52b7cd123f6d1b9ed76b08f2ee7d9433` | Detected | This driver has powerful abilities |
| Netfilter.sys | `530f12f8058199964d0b41f1856185ec` | Detected | This driver has powerful abilities |
| netfilter2.sys | `546107a0f37686b2417f1be2e05305f6` | Detected | This driver has powerful abilities |
| LgDataCatcher.sys | `58e6c458409f748711353beb9acfc8ed` | Detected | This driver has powerful abilities |
| nvflash.sys | `5c5f1c2dc6c2479bafec7c010c41c6ec` | Detected | This driver has powerful abilities |
| netfilter2.sys | `5c7d08cafbb96b0812a90ce4de52869a` | Detected | This driver has powerful abilities |
| netfilter2.sys | `6088826a0114f777e486ff093a8d4150` | Detected | This driver has powerful abilities |
| mhyprotnap.sys | `64ae0358860e2a5b658383f7e651038e` | Detected | This driver has powerful abilities |
| nicm.sys | `6a1ff4806c1a6e897208f48a1f5b062f` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `6e1d33edc594af4d0e42a4b945a4f5f5` | Detected | This driver has powerful abilities |
| nvflash.sys | `6f7125540e5e90957ba5f8d755a8d570` | Detected | This driver has powerful abilities |
| netfilter2.sys | `724c7d404a7c182084c6f6c2d20e9e05` | Detected | This driver has powerful abilities |
| nvflash.sys | `7951fa3096c99295d681acb0742506bf` | Detected | This driver has powerful abilities |
| nicm.sys | `79bfbeb4e8cfdd0cb1d73612360bd811` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `804c3cda22b58a6b4eec8a1a789e5e27` | Detected | This driver has powerful abilities |
| netfilter2.sys | `837b27efec864ae45d89cfffc1e635f0` | Detected | This driver has powerful abilities |
| nvflash.sys | `84fb76ee319073e77fb364bbbbff5461` | Detected | This driver has powerful abilities |
| nicm.sys | `91755cc5c3ccf97313dc2bece813b4d9` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `927b1f6b14c51cb5491f286cbcfaed81` | Detected | This driver has powerful abilities |
| mhyprotect.sys | `982d39a9c76395dd4c826fe77c00a4bd` | Detected | This driver has powerful abilities |
| msio32.sys | `9c00a44418a8e719c0034f0d55802693` | Detected | This driver has powerful abilities |
| Netfilter.sys | `9c46269615ae06f912463ddc28319157` | Detected | This driver has powerful abilities |
| Netfilter.sys | `a01abca106a37eb4e7f96b1c4be38712` | Detected | This driver has powerful abilities |
| Netfilter.sys | `a07f5f368deb3569ec3129fa55da4041` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `a19eca4bc9dab100a0f0a1d5a1221fdc` | Detected | This driver has powerful abilities |
| Netfilter.sys | `a57e4e3a3fa46bbdbc9d803283af3479` | Detected | This driver has powerful abilities |
| netflt.sys | `a5ce055e8970dc56498e3525d61e4982` | Detected | This driver has powerful abilities |
| nvflash.sys | `a5ff71e189b462d2b1f0e9e8c4668d79` | Detected | This driver has powerful abilities |
| mhyprotrpg.Sys | `a860d74c13d125d7c6253a4dc3b47ddf` | Detected | This driver has powerful abilities |
| nicm.sys | `a87689b1067edacc48fddf90020dee23` | Detected | This driver has powerful abilities |
| nicm.sys | `a926b64be7c27ccb96e687a3924de298` | Detected | This driver has powerful abilities |
| LgDataCatcher.sys | `aca70899d834124fa02dc52f098cad05` | Detected | This driver has powerful abilities |
| nicm.sys | `afae2a21e36158f5cf4f76f896649c75` | Detected | This driver has powerful abilities |
| netfilter2.sys | `b04685112a0a8f7689c8d827bfcfe158` | Detected | This driver has powerful abilities |
| nvflash.sys | `ba86e444ae837476e7ccdd06f8867795` | Detected | This driver has powerful abilities |
| NICM.sys | `c0e2a64ba0d23ab95258372457060143` | Detected | This driver has powerful abilities |
| netfilter2.sys | `c3e397dc9fb61a75521548048458a018` | Detected | This driver has powerful abilities |
| netfilter2.sys | `c56a3a74019e2304af8c19e8e17dd9d3` | Detected | This driver has powerful abilities |
| netfilter2.sys | `c6dcf97b669be21dffd4e96aecec3066` | Detected | This driver has powerful abilities |
| nicm.sys | `c9390a8f3ca511c1306a039ca5d80997` | Detected | This driver has powerful abilities |
| Netfilter.sys | `cb34374f1b5fb771076872c6b14b7501` | Detected | This driver has powerful abilities |
| nvflash.sys | `cf1113723e3c1c71af80d228f040c198` | Detected | This driver has powerful abilities |
| nicm.sys | `d43dcba796b40234267ad2862fa52600` | Detected | This driver has powerful abilities |
| mapmom.sys | `d988f9a62b8a4936a47aa70d6bc52c27` | Detected | This driver has powerful abilities |
| MsIo32.sys | `d9e7e5bcc5b01915dbcef7762a7fc329` | Detected | This driver has powerful abilities |
| netfilter2.sys | `dc83a482d5900f19c0b92b9d183449ed` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `de1483e962bae5db0735872c036e404f` | Detected | This driver has powerful abilities |
| netfilter2.sys | `e1190b7a0bd3b8cc3a819d471ede264f` | Detected | This driver has powerful abilities |
| netfilter2.sys | `e3b79b124fe408b971d18fd3a25b5ba0` | Detected | This driver has powerful abilities |
| Netfilter.sys | `e3fb0f73f17f1fe04ae8fa9448d2f92b` | Detected | This driver has powerful abilities |
| nicm.sys | `e4ff4edce076f21f5f8d082a62c9db8b` | Detected | This driver has powerful abilities |
| netfilter2.sys | `e5df31054a60be8aa858a28a8fe0f73e` | Detected | This driver has powerful abilities |
| netfilter2.sys | `e9e4b27f98eb15dcfc01837e7816ad67` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `eac4a15c3d19af7f579b7d9ad2751543` | Detected | This driver has powerful abilities |
| nicm.sys | `f0470f82ba58bc4309f83a0f2aefa4d5` | Detected | This driver has powerful abilities |
| nicm.sys | `f0fdfdf3303e2f7c141aa3a24d523af1` | Detected | This driver has powerful abilities |
| nicm.sys | `f30db62d02a69c36ccb01ac9d41dc085` | Detected | This driver has powerful abilities |
| nicm.sys | `f44f6ec546850ceb796a2cb528928a91` | Detected | This driver has powerful abilities |
| nicm.sys | `f544f9925cab71786e57241c10e08633` | Detected | This driver has powerful abilities |
| NICM.SYS | `f690bfc0799e51a626ba3931960c3173` | Detected | This driver has powerful abilities |
| Netfilter.sys | `f783cf9084f1cefa87e9e5a302d4d18a` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `f8c5b8f95c6f86537a689f4083c54a18` | Detected | This driver has powerful abilities |
| nicm.sys | `fadf9c1365981066c39489397840f848` | Detected | This driver has powerful abilities |
| nvflsh32.sys | `fc190e931663988766794e2776b84bc2` | Detected | This driver has powerful abilities |

### Batch 27

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| sfdrvx64.sys | `0ffe35f0b0cd5a324bbe22f02569ae3b` | Detected | This driver has powerful abilities |
| sfdrvx64.sys | `12583af6cbe0050651eaf2723b3ad7b3` | Detected | This driver has powerful abilities |
| skill.sys | `2b36d61f6e7420977648ed27e784adf1` | Detected | This driver has powerful abilities |
| pchunter.sys | `366bd312aad96a7eb4912688b9e8d268` | Detected | This driver has powerful abilities |
| sfdrvx32.sys | `3fa2e254bfbce52b3c6f1bf23aab6911` | Detected | This driver has powerful abilities |
| rtkiow8x64.sys | `480f2ca1679056019dbc8abece3fa3cb` | Detected | This driver has powerful abilities |
| phydmaccx64.sys | `4c2a43fb610d0f51a9531ebe8420c20a` | Detected | This driver has powerful abilities |
| rtcoremini64.sys | `52cb7756bb236b966f75089edb309920` | Detected | This driver has powerful abilities |
| ProxyDrv.sys | `54313eadbe10511393d42b902436a30d` | Detected | This driver has powerful abilities |
| tfbfs3ped.sys | `59a48daa7dbdcb13bd0a11c71e1ad2f7` | Detected | This driver has powerful abilities |
| test2.sys | `665a059e07c388eaf57dc04aec0c8552` | Detected | This driver has powerful abilities |
| sfdrvx64.sys | `7455ed832a33fef453407f5411c3342d` | Detected | This driver has powerful abilities |
| phydmaccx86.sys | `8af7fc0eb2e945c1be06238bde456091` | Detected | This driver has powerful abilities |
| sfdrvx32.sys | `9f70cd5edcc4efc48ae21e04fb03be9d` | Detected | This driver has powerful abilities |
| ProxyDrv.sys | `b224ef59e8f31d8f397000fe6548b0c7` | Detected | This driver has powerful abilities |
| PCHunter.sys | `c2c1b8c00b99e913d992a870ed478a24` | Detected | This driver has powerful abilities |
| spf.sys | `c4bacbaea0b1ae94c6c9583ba27b2fbe` | **Unsuccessful** | No warning signs found |
| sfdrvx32.sys | `dc8d2952fb6ffbaec67bd1b93a34df11` | Detected | This driver has powerful abilities |

### Batch 28

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| VBoxUSBMon.sys | `0f651c53a63cef2d96be95c1638fa5bc` | **Unsuccessful** | We could only check part of this driver |
| echo_driver.sys | `1585d3eda733dfe42202bb98f95f7f5d` | Detected | This driver has powerful abilities |
| echo_driver.sys | `187ddca26d119573223cf0a32ba55a61` | Detected | This driver has powerful abilities |
| VBoxTAP.sys | `298f30c20c6b2b5b56f9946fb4e6f85a` | Detected | This driver has powerful abilities |
| SysDrv3S.sys | `31eca8c0b32135850d5a50aee11fec87` | Detected | This driver has powerful abilities |
| Tmel.sys | `4064a81b6339992cbb4171b43b9a69dc` | Detected | This driver has powerful abilities |
| yyprotect64.sys | `44c491b809823eba8747e08f3ec68829` | **Unsuccessful** | This file looks damaged |
| echo_driver.sys | `5fea22f442e7fd34a54008e363446d13` | Detected | This driver has powerful abilities |
| VBoxUSB.Sys | `65b979bcab915c3922578fe77953d789` | Detected | This driver has powerful abilities |
| VBoxUSB.Sys | `667843470a9f0e910c65cb41a749d104` | Detected | This driver has powerful abilities |
| VBoxMouseNT.sys | `77fee376657e3178546185d135656268` | Detected | This driver has powerful abilities |
| titidrv.sys | `79e368a81e3a7ae8a5d2db97dd5138e2` | Detected | This driver has powerful abilities |
| xjokercontroller.sys | `7b2918d0a19ca452d39ec59b7670e880` | Detected | This driver has powerful abilities |
| VBoxUSBMon.sys | `7ed45f56d809eed09a805402a7b92a49` | Detected | This driver has powerful abilities |
| VBoxTAP.sys | `9b25ccf5765034119a61c9beb2ad1369` | Detected | This driver has powerful abilities |
| vboxguest.sys | `d04f5388e962cd21462bcc54180e84e0` | Detected | This driver has powerful abilities |
| Tmel.sys | `d052dc4ac3c5bfe34f04abc62a153847` | Detected | This driver has powerful abilities |
| Tmel.sys | `e58491b5aec097f17e310f83e82ae0c8` | Detected | This driver has powerful abilities |
| VBoxUSB.Sys | `f142e613d2ebc11c6bec22baf9392337` | Detected | This driver has powerful abilities |
| vboxguest.sys | `ff7cc8b6553ab57c53d5bc8afcf50f67` | Detected | This driver has powerful abilities |

### Batch 29

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| EIO.sys | `00143c457c8885fd935fc5d5a6ba07a4` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `030c8432981e4d41b191624b3e07afe2` | Detected | This driver has powerful abilities |
| aswArPot.sys | `045ef7a39288ba1f4b8d6eca43def44f` | Detected | This driver has powerful abilities |
| aswArPot.sys | `0e207ef80361b3d047a2358d0e2206b4` | Detected | This driver has powerful abilities |
| aswArPot.sys | `11dc5523bb559f8d2ce637f6a2b70dea` | Detected | This driver has powerful abilities |
| AsUpIO.sys, asio.sys | `1392b92179b07b672720763d9b1028a5` | Detected | This driver has powerful abilities |
| aswArPot.sys | `13e5678932fe26a7a7f864acbff40e82` | **Unsuccessful** | This is a regular program, not a driver |
| aswArPot.sys | `14add4f16d80595e6e816abf038141e5` | Detected | This driver has powerful abilities |
| aswArPot.sys | `16472fca75ab4b5647c99de608949cde` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `17b97fbe2e8834d7ad30211635e1b271` | Detected | This driver has powerful abilities |
| aswArPot.sys | `25190f667f31318dd9a2e36383d5709f` | Detected | This driver has powerful abilities |
| aswArPot.sys | `259381daae0357fbfefe1d92188c496a` | Detected | This driver has powerful abilities |
| atillk64.sys | `26d973d6d9a0d133dfda7d8c1adc04b7` | Detected | This driver has powerful abilities |
| atillk64.sys | `27d21eeff199ed555a29ca0ea4453cfb` | **Unsuccessful** | We can't look inside this driver |
| aswArPot.sys | `300d6ac47a146eb8eb159f51bc13f7cf` | Detected | This driver has powerful abilities |
| amigendrv64.sys | `32365e3e64d28cc94756ac9a09b67f06` | Detected | This driver has powerful abilities |
| EIO.sys | `343ada10d948db29251f2d9c809af204` | Detected | This driver has powerful abilities |
| aswArPot.sys | `35c8fdf881909fa28c92b1c2741ac60b` | Detected | This driver has powerful abilities |
| BS_I2cIo.sys | `3c4154866f3d483fdc9f4f64ef868888` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `4814205270caa80d35569eee8081838e` | Detected | This driver has powerful abilities |
| aswArPot.sys | `53bb10742e10991af4ad280fcb134151` | Detected | This driver has powerful abilities |
| aswArPot.sys | `54d015e3c3f31090db762f0dd5ad43c0` | Detected | This driver has powerful abilities |
| aswArPot.sys | `56a9e9b5334f8698a0ede27c64140982` | Detected | This driver has powerful abilities |
| aswArPot.sys | `595363661db3e50acc4de05b0215cc6f` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `5a1ee9e6a177f305765f09b0ae6ac1c5` | Detected | This driver has powerful abilities |
| atillk64.sys | `5e35c049bc8076406910da36edf9212d` | Detected | This driver has powerful abilities |
| aswArPot.sys | `6212832f13b296ddbc85b24e22edb5ec` | Detected | This driver has powerful abilities |
| atillk64.sys | `62f02339fe267dc7438f603bfb5431a1` | Detected | This driver has powerful abilities |
| aswArPot.sys | `65e6718a547495c692e090d7887d247b` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `6682176866d6bd6b4ea3c8e398bd3aae` | Detected | This driver has powerful abilities |
| aswArPot.sys | `66e0db8a5b0425459d0430547ecbb3db` | Detected | This driver has powerful abilities |
| KfeCo10X64.sys | `697f698b59f32f66cd8166e43a5c49c7` | Detected | This driver has powerful abilities |
| AsUpIO.sys | `6d4159694e1754f262e326b52a3b305a` | Detected | This driver has powerful abilities |
| EIO.sys | `6dd82d91f981893be57ff90101a7f7f1` | Detected | This driver has powerful abilities |
| aswArPot.sys | `700d6a0331befd4ed9cfbb3234b335e7` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `715ac0756234a203cb7ce8524b6ddc0d` | Detected | This driver has powerful abilities |
| atillk64.sys | `7461f0f9b931044a9d5f1d44eb4e8e09` | **Unsuccessful** | We can't look inside this driver |
| atillk64.sys | `7962d91b1f53ce55c7338788bd4eb378` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `7a17e05b826b145a57ecd0d57b9a7238` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `7ee0c884e7d282958c5b3a9e47f23e13` | Detected | This driver has powerful abilities |
| aswArPot.sys | `7fbd3b4488a12eab56c54e7bb91516f3` | Detected | This driver has powerful abilities |
| aswArPot.sys | `812e960977116bf6d6c1ccf8b5dd351f` | Detected | This driver has powerful abilities |
| aswArPot.sys | `84c4d8ae023ca9bb60694fa467141247` | Detected | This driver has powerful abilities |
| aswArPot.sys | `88d5fc86f0dd3a8b42463f8d5503a570` | Detected | This driver has powerful abilities |
| aswArPot.sys | `93a23503e26773c27ed1da06bb79e7a4` | Detected | This driver has powerful abilities |
| aswArPot.sys | `9496585198d726000ea505abc39dbfe9` | Detected | This driver has powerful abilities |
| aswArPot.sys | `94999245e9580c6228b22ac44c66044c` | Detected | This driver has powerful abilities |
| aswArPot.sys | `991230087394738976dbd44f92516cae` | Detected | This driver has powerful abilities |
| AsUpIO.sys | `9ba7c30177d2897bb3f7b3dc2f95ae0a` | Detected | This driver has powerful abilities |
| aswArPot.sys | `9eb524c5f92e5b80374b8261292fdeb5` | Detected | This driver has powerful abilities |
| aswArPot.sys | `9f3b5de6fe46429bed794813c6ae8421` | Detected | This driver has powerful abilities |
| atillk64.sys | `a0074303fe697a36d9397c0122e04973` | Detected | This driver has powerful abilities |
| aswArPot.sys | `a179c4093d05a3e1ee73f6ff07f994aa` | Detected | This driver has powerful abilities |
| aswArPot.sys | `a22626febc924eb219a953f1ee2b9600` | Detected | This driver has powerful abilities |
| aswArPot.sys | `a3af4a4fa6cba27284f8289436c2f074` | Detected | This driver has powerful abilities |
| aswArPot.sys | `a4531040276080441974d9e00d8d4cfa` | Detected | This driver has powerful abilities |
| etdsupp.sys | `a92bf3c219a5fa82087b6c31bdf36ff3` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `b12d1630fd50b2a21fd91e45d522ba3a` | Detected | This driver has powerful abilities |
| EIO.sys | `be9eeea2a8cac5f6cd92c97f234e2fe1` | Detected | This driver has powerful abilities |
| aswArPot.sys | `c61876aaca6ce822be18adb9d9bd4260` | Detected | This driver has powerful abilities |
| KfeCo11X64.sys | `c901887f28bbb55a10eb934755b47227` | Detected | This driver has powerful abilities |
| aswArPot.sys | `cb31f1b637056a3d374e22865c41e6d9` | Detected | This driver has powerful abilities |
| aswArPot.sys | `cc8855fe30a9cdef895177a4cf1a3dad` | Detected | This driver has powerful abilities |
| aswArPot.sys | `ceac1347acae9ad9496d4b0593256522` | Detected | This driver has powerful abilities |
| aswArPot.sys | `d0a5b98788e480c12afc65ad3e6d4478` | Detected | This driver has powerful abilities |
| LMIinfo.sys | `d4f7c14e92b36c341c41ae93159407dd` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `dbf11f3fad1db3eb08e2ee24b5ebfb95` | Detected | This driver has powerful abilities |
| aswArPot.sys | `dcd966874b4c8c952662d2d16ddb4d7c` | Detected | This driver has powerful abilities |
| aswArPot.sys | `e4d4a22cbf94e6b0a92fc36d46741f56` | Detected | This driver has powerful abilities |
| aswArPot.sys | `e7273e17ac85dc4272c4c4400091a19e` | Detected | This driver has powerful abilities |
| atillk64.sys | `ee59b64ae296a87bf7a6aee38ad09617` | **Unsuccessful** | We can't look inside this driver |
| aswArPot.sys | `f0aeb731d83f7ab6008c92c97faf6233` | Detected | This driver has powerful abilities |
| irec.sys | `f1a203406a680cc7e4017844b129dcbf` | Detected | This driver has powerful abilities |
| aswArPot.sys | `f83c61adbb154d46dd8f77923aa7e9c3` | Detected | This driver has powerful abilities |
| ATSZIO.sys | `f84da507b3067f019c340b737cd68d32` | Detected | This driver has powerful abilities |
| AsUpIO.sys | `f8dce1eb0f9fcaf07f68fe290aa629e4` | Detected | This driver has powerful abilities |

### Batch 30

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| cpuz.sys | `0283b43c6bc965175a1c92b255d39556` | Detected | This driver has powerful abilities |
| gdrv.sys | `043d5a1fc66662a3f91b8a9c027f9be9` | Detected | This driver has powerful abilities |
| cpuz.sys | `047c06d4d38ea443c9af23a501c4480d` | **Unsuccessful** | We can't look inside this driver |
| elbycdio.sys | `05b4463677e2566414ad53434ad9e7e5` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `0634299fc837b47b531e4762d946b2ae` | Detected | This driver has powerful abilities |
| cpuz.sys | `07493c774aa406478005e8fe52c788b2` | Detected | This driver has powerful abilities |
| elbycdio.sys | `07fc1e043654fdde56da98d93523635c` | Detected | This driver has powerful abilities |
| elbycdio.sys | `084a13f18856d610d44d3109a9d2acde` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `0a653d9d0594b152ca835d0b2593269f` | Detected | This driver has powerful abilities |
| cpuz.sys | `0d4306983e694c1f34920bae12d887e6` | Detected | This driver has powerful abilities |
| cpuz.sys | `0e14b69dcf67c20343f85f9fdb5b9300` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `10e681ce84afdd642e59ddfdb28284e9` | Detected | This driver has powerful abilities |
| cpuz.sys | `118f3fdba730094d17aa1b259586aef6` | Detected | This driver has powerful abilities |
| EneIo64.sys, winio64.sys | `11fb599312cb1cf43ca5e879ed6fb71e` | Detected | This driver has powerful abilities |
| cpuz.sys | `13a0d3f9d5f39adaca0a8d3bb327eb31` | Detected | This driver has powerful abilities |
| gdrv.sys | `1549e6cbce408acaddeb4d24796f2eaf` | Detected | This driver has powerful abilities |
| elbycdio.sys | `15814b675e9d08953f2c64e4e5ccb4f4` | Detected | This driver has powerful abilities |
| cpuz.sys | `17719a7f571d4cd08223f0b30f71b8b8` | Detected | This driver has powerful abilities |
| elbycdio.sys | `178cc9403816c082d22a1d47fa1f9c85` | Detected | This driver has powerful abilities |
| gvcidrv64.sys | `1a22a85489a94db6ff68cd624ef43bad` | Detected | This driver has powerful abilities |
| cpuz.sys | `1b76363059fef4f7da752eb0dfb0c1e1` | Detected | This driver has powerful abilities |
| cpuz.sys | `1bca427ab8e67a9db833eb8f0ff92196` | Detected | This driver has powerful abilities |
| gdrv.sys | `1cff7b947f8c3dea1d34dc791fc78cdc` | Detected | This driver has powerful abilities |
| cpuz.sys | `1f263a57c5ef46c8577744ecb32c9548` | Detected | This driver has powerful abilities |
| ene.sys | `1f3522c5db7b9dcdd7729148f105018e` | Detected | This driver has powerful abilities |
| cpuz.sys | `212bfd1ef00e199a365aeb74a8182609` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `21be10f66bb65c1d406407faa0b9ba95` | Detected | This driver has powerful abilities |
| cpuz.sys | `22ca5fe8fb0e5e22e6fb0848108c03f4` | Detected | This driver has powerful abilities |
| elbycdio.sys | `238769fd8379ec476c1114bd2bd28ca6` | Detected | This driver has powerful abilities |
| elbycdio.sys | `239224202ccdea1f09813a70be8413ee` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `24fe18891c173a7c76426d08d2b0630e` | Detected | This driver has powerful abilities |
| cpuz.sys | `262969a3fab32b9e17e63e2d17a57744` | Detected | This driver has powerful abilities |
| cpuz.sys | `26ce59f9fc8639fd7fed53ce3b785015` | Detected | This driver has powerful abilities |
| cpuz.sys | `2714c93eb240375a2893ed7f8818004f` | Detected | This driver has powerful abilities |
| cpuz.sys | `279f3b94c2b9ab5911515bc3e0ecf175` | **Unsuccessful** | We can't look inside this driver |
| ElbyCDIO.sys, elbycdio.sys | `28cb0b64134ad62c2acf77db8501a619` | Detected | This driver has powerful abilities |
| cpuz.sys | `29872c7376c42e2a64fa838dad98aa11` | Detected | This driver has powerful abilities |
| CupFixerx64.sys | `2b3e0db4f00d4b3d0b4d178234b02e72` | Detected | This driver has powerful abilities |
| cpuz.sys | `2b8814cff6351c2b775387770053bdec` | Detected | This driver has powerful abilities |
| cpuz.sys | `2da269863ed99be7b6b8ec2adc710648` | Detected | This driver has powerful abilities |
| cpuz.sys | `2dbc09c853c4bf2e058d29aaa21fa803` | Detected | This driver has powerful abilities |
| cpuz.sys | `2e3dbb01b282a526bdc3031e0663c41c` | Detected | This driver has powerful abilities |
| cpuz.sys | `2f8653034a35526df88ea0c62b035a42` | Detected | This driver has powerful abilities |
| cpuz.sys | `2ff629de3667fcd606a0693951f1c1a9` | **Unsuccessful** | We can't look inside this driver |
| CorsairLLAccess64.sys | `30efb7d485fc9c28fe82a97deac29626` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `31c74ebdf17f3cc1743cc5bea8ac2969` | Detected | This driver has powerful abilities |
| gdrv.sys | `31f34de4374a6ed0e70a022a0efa2570` | Detected | This driver has powerful abilities |
| cpuz.sys | `332db70d2c5c332768ab063ba6ac8433` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `3411fdf098aa20193eee5ffa36ba43b2` | Detected | This driver has powerful abilities |
| elbycdio.sys | `37c3a9fef349d13685ec9c2acaaeafce` | Detected | This driver has powerful abilities |
| elbycdio.sys | `3836e2db9034543f63943cdbb52a691a` | Detected | This driver has powerful abilities |
| elbycdio.sys | `384370c812acb7181f972d57dc77c324` | Detected | This driver has powerful abilities |
| elbycdio.sys | `389823db299b350f2ee830d47376eeac` | Detected | This driver has powerful abilities |
| cpuz.sys | `3ab94fba7196e84a97e83b15f7bcb270` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `3b41f4ccee2c1f132ffc7cdd9e5dd98e` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `3b9698a9ee85f0b4edf150deef790ccd` | Detected | This driver has powerful abilities |
| gdrv.sys | `3c55092900343d3d28564e2d34e7be2c` | Detected | This driver has powerful abilities |
| cpuz.sys | `43bfc857406191963f4f3d9f1b76a7bf` | Detected | This driver has powerful abilities |
| cpuz.sys | `44a3b9cc0a8e89c11544932b295ea113` | Detected | This driver has powerful abilities |
| cpuz.sys | `4885e1bf1971c8fa9e7686fd5199f500` | Detected | This driver has powerful abilities |
| cpuz.sys | `4a85754636c694572ca9f440d254f5ce` | Detected | This driver has powerful abilities |
| gdrv.sys | `4e093256b034925ecd6b29473ff16858` | Detected | This driver has powerful abilities |
| elbycdio.sys | `4f5ca81806098204c4dea0927a8fec66` | Detected | This driver has powerful abilities |
| cpuz.sys | `5158f786afa19945d19bee9179065e4d` | Detected | This driver has powerful abilities |
| elbycdio.sys | `520c18f50d3cb2ce162767c4c1998b86` | Detected | This driver has powerful abilities |
| cpuz.sys | `5212e0957468d3f94d90fa7a0f06b58f` | Detected | This driver has powerful abilities |
| cpuz.sys | `549e5148be5e7be17f9d416d8a0e333e` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `557fd33ee99db6fe263cfcb82b7866b3` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `56b54823a79a53747cbe11f8c4db7b1e` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `592756f68ab8ae590662b0c4212a3bb9` | Detected | This driver has powerful abilities |
| elbycdio.sys | `5c5e3c7ca39d9472099ea81c329b7d75` | Detected | This driver has powerful abilities |
| cpuz.sys | `5e71c0814287763d529822d0a022e693` | Detected | This driver has powerful abilities |
| cpuz.sys | `641243746597fbd650e5000d95811ea3` | Detected | This driver has powerful abilities |
| cpuz.sys | `649ff59b8e571c1fc6535b31662407aa` | Detected | This driver has powerful abilities |
| cpuz.sys | `65c069af3875494ec686afbb0c3da399` | Detected | This driver has powerful abilities |
| eneio64.sys | `66066d9852bc65988fb4777f0ff3fbb4` | Detected | This driver has powerful abilities |
| cpuz.sys | `6ae4dec687ac6d1b635a4e351dddf73e` | Detected | This driver has powerful abilities |
| BS_RCIOW1064.sys | `6b6dfb6d952a2e36efd4a387fdb94637` | Detected | This driver has powerful abilities |
| cpuz.sys | `6bada94085b6709694f8327c211d12e1` | Detected | This driver has powerful abilities |
| cpuz.sys | `6c28461e78f8d908ca9a66bad2e212f7` | Detected | This driver has powerful abilities |
| cpuz.sys | `6f5cf7feb9bb8108b68f169b8e625ffe` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `702d5606cf2199e0edea6f0e0d27cd10` | Detected | This driver has powerful abilities |
| cpuz.sys | `729dd4df669dc96e74f4180c6ee2a64b` | Detected | This driver has powerful abilities |
| cpuz.sys | `743c403d20a89db5ed84c874768b7119` | Detected | This driver has powerful abilities |
| cpuz.sys | `75dbd5db9892d7451d0429bec1aabe1a` | Detected | This driver has powerful abilities |
| cpuz.sys | `75fa19142531cbf490770c2988a7db64` | Detected | This driver has powerful abilities |
| cpuz.sys | `76355d5eafdfa3e9b7580b9153de1f30` | Detected | This driver has powerful abilities |
| gdrv.sys | `7907e14f9bcf3a4689c9a74a1a873cb6` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `79ab228766c76cfdf42a64722821711e` | Detected | This driver has powerful abilities |
| HpPortIox64.sys | `7b9e1e5e8ff4f18f84108bb9f7b5d108` | Detected | This driver has powerful abilities |
| cpuz.sys | `7c4e513702a0322b0e3bce29dea9e3e9` | Detected | This driver has powerful abilities |
| elbycdio.sys | `7db75077d53a63531ef2742d98ca6acc` | Detected | This driver has powerful abilities |
| ene.sys | `7e6e2ed880c7ab115fca68136051f9ce` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `803a371a78d528a44ef8777f67443b16` | Detected | This driver has powerful abilities |
| cpuz.sys | `80b4041695810f98e1c71ff0cf420b6d` | Detected | This driver has powerful abilities |
| cpuz.sys | `82854a57630059d1ce2870159dc2f86b` | Detected | This driver has powerful abilities |
| eneio64.sys | `86fd54c56dcafe2de918c36f8dfda67e` | Detected | This driver has powerful abilities |
| cpuz.sys | `8741e6df191c805028b92cec44b1ba88` | Detected | This driver has powerful abilities |
| ene.sys | `8942e9fa2459b1e179a6535ca16a2fb4` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `8ac6d458abbe4f5280996eb90235377c` | Detected | This driver has powerful abilities |
| cpuz.sys | `8ad9dfc971df71cd43788ade6acf8e7d` | Detected | This driver has powerful abilities |
| GVCIDrv64.sys | `8b287636041792f640f92e77e560725e` | Detected | This driver has powerful abilities |
| cpuz.sys | `8b47c5580b130dd3f580af09323bc949` | Detected | This driver has powerful abilities |
| cpuz.sys | `8d14b013fc2b555e404b1c3301150c34` | Detected | This driver has powerful abilities |
| cpuz.sys | `8ea94766cd7890483449dc193d267993` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `8f5b84350bfc4fe3a65d921b4bd0e737` | Detected | This driver has powerful abilities |
| cpuz.sys | `8ff0f73158ec15de8e548b00608c5822` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `945ef111161bae49075107e5bc11a23f` | Detected | This driver has powerful abilities |
| elbycdio.sys | `94c80490b02cc655d2d80597c3aef08f` | Detected | This driver has powerful abilities |
| cpuz.sys | `94ccef76fda12ab0b8270f9b2980552b` | Detected | This driver has powerful abilities |
| gdrv.sys | `95a95e28cf5ee4ece6ffbaf169358192` | Detected | This driver has powerful abilities |
| cpuz.sys | `95c88d25e211a4d52a82c53e5d93e634` | Detected | This driver has powerful abilities |
| elbycdio.sys | `978cd6d9666627842340ef774fd9e2ac` | Detected | This driver has powerful abilities |
| gdrv.sys | `9ab9f3b75a2eb87fafb1b7361be9dfb3` | Detected | This driver has powerful abilities |
| cpuz.sys | `9b157f1261a8a42e4ef5ec23dd4cda9e` | Detected | This driver has powerful abilities |
| cpuz.sys | `9cc757a18b86408efc1ce3ed20cbcdac` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `a223f8584bcb978c003dd451b1439f8d` | Detected | This driver has powerful abilities |
| cpuz.sys | `a453083b8f4ca7cb60cac327e97edbe2` | Detected | This driver has powerful abilities |
| cpuz.sys | `a610cd4c762b5af8575285dafb9baa8f` | **Unsuccessful** | We can't look inside this driver |
| HpPortIox64.sys | `a641e3dccba765a10718c9cb0da7879e` | Detected | This driver has powerful abilities |
| gdrv.sys | `a72e10ecea2fdeb8b9d4f45d0294086b` | Detected | This driver has powerful abilities |
| cpuz.sys | `a89ca92145fc330adced0dd005421183` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `aa5dd4beca6f67733e04d9d050ecd523` | Detected | This driver has powerful abilities |
| cpuz.sys | `aa69b4255e786d968adbd75ba5cf3e93` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `aaa8999a169e39fb8b48ae49cd6ac30a` | Detected | This driver has powerful abilities |
| cpuz.sys | `ab4ee84e09b09012ac86d3a875af9d43` | Detected | This driver has powerful abilities |
| gvcidrv64.sys | `acd221ff7cf10b6117fd609929cde395` | Detected | This driver has powerful abilities |
| elbycdio.sys | `ae5eb2759305402821aeddc52ba9a6d6` | Detected | This driver has powerful abilities |
| cpuz.sys | `b0809d8adc254c52f9d06362489ce474` | Detected | This driver has powerful abilities |
| gdrv.sys | `b0954711c133d284a171dd560c8f492a` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `b34361d151c793415ef92ee5d368c053` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `b5326548762bfaae7a42d5b0898dfeac` | Detected | This driver has powerful abilities |
| cpuz.sys | `b5f96dd5cc7d14a9860ab99d161bf171` | Detected | This driver has powerful abilities |
| cpuz.sys | `be17a598e0f5314748ade0871ad343e7` | Detected | This driver has powerful abilities |
| cpuz.sys | `bf581e9eb91bace0b02a2c5a54bf1419` | Detected | This driver has powerful abilities |
| cpuz.sys | `c046ca4da48db1524ddf3a49a8d02b65` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `c08063f052308b6f5882482615387f30` | Detected | This driver has powerful abilities |
| cpuz.sys | `c2eb4539a4f6ab6edd01bdc191619975` | Detected | This driver has powerful abilities |
| cpuz.sys | `c31610f4c383204a1fc105c54b7403c9` | Detected | This driver has powerful abilities |
| cpuz.sys | `c516acb873c7f8c24a0431df8287756e` | Detected | This driver has powerful abilities |
| cpuz.sys | `c5e7e8ca0d76a13a568901b6b304c3ba` | Detected | This driver has powerful abilities |
| cpuz.sys | `c6cfa2d6e4c443e673c2c12417ea3001` | Detected | This driver has powerful abilities |
| gdrv.sys | `c832a4313ff082258240b61b88efa025` | Detected | This driver has powerful abilities |
| cpuz.sys | `c9c25778efe890baa4087e32937016a0` | Detected | This driver has powerful abilities |
| elbycdio.sys | `c9c7113f5e15f70fcc576e835c859d56` | Detected | This driver has powerful abilities |
| cpuz.sys | `ccb09eb78e047c931708149992c2e435` | Detected | This driver has powerful abilities |
| cpuz.sys | `ce57844fb185d0cdd9d3ce9e5b6a891d` | Detected | This driver has powerful abilities |
| cpuz.sys | `cf7aeedd674417b648fc334d179c94ae` | Detected | This driver has powerful abilities |
| cpuz.sys | `d011d5fecdc94754bf02014cb229d6bc` | Detected | This driver has powerful abilities |
| cpuz.sys | `d0c2caa17c7b6d2200e1b5aa9d07135e` | Detected | This driver has powerful abilities |
| elbycdio.sys | `d1f9ffe5569642c8f8c10ed7ee5d9391` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `d21fba3d09e5b060bd08796916166218` | Detected | This driver has powerful abilities |
| GLCKIO2.sys | `d253c19194a18030296ae62a10821640` | Detected | This driver has powerful abilities |
| gdrv.sys | `d556cb79967e92b5cc69686d16c1d846` | Detected | This driver has powerful abilities |
| cpuz.sys | `d6c4baecff632d6ad63c45fc39e04b2f` | **Unsuccessful** | We can't look inside this driver |
| cpuz.sys | `d74d202646e5a6d0d2c4207e1f949826` | Detected | This driver has powerful abilities |
| GLCKIO2.sys | `dedd07993780d973c22c93e77ab69fa3` | Detected | This driver has powerful abilities |
| cpuz.sys | `e027daa2f81961d09aef88093e107d93` | Detected | This driver has powerful abilities |
| cpuz.sys | `e0bfbdf3793ea2742c03f5a82cb305a5` | Detected | This driver has powerful abilities |
| cpuz.sys | `e0fb44aba5e7798f2dc637c6d1f6ca84` | Detected | This driver has powerful abilities |
| DirectIo32.sys | `e140cb81bd27434fc4fd9080b7551922` | Detected | This driver has powerful abilities |
| cpuz.sys | `e323413de3caec7f7730b43c551f26a0` | Detected | This driver has powerful abilities |
| cpuz.sys | `e425c66663c96d5a9f030b0ad4d219a8` | Detected | This driver has powerful abilities |
| elbycdio.sys | `e4788e5b3e5f0a0bbb318a9c426c2812` | Detected | This driver has powerful abilities |
| cpuz.sys | `e68972cd9f28f0be0f9df7207aba9d1d` | Detected | This driver has powerful abilities |
| GLCKIO2.sys | `e700a820f117f65e813b216fccbf78c9` | Detected | This driver has powerful abilities |
| cpuz.sys | `e747f164fc89566f934f9ec5627cd8c3` | **Unsuccessful** | We can't look inside this driver |
| DirectIo32.sys | `e913a51f66e380837ffe8da6707d4cc4` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `e9ccb6bac8715918a2ac35d8f0b4e1e6` | Detected | This driver has powerful abilities |
| elbycdio.sys | `ea2ff60fcce3b9ffe0bd77658b88512d` | Detected | This driver has powerful abilities |
| CorsairLLAccess64.sys | `f042e8318cf20957c2339d96690c3186` | Detected | This driver has powerful abilities |
| ElbyCDIO.sys, elbycdio.sys | `f141db170bb4c6e088f30ddc58404ad3` | Detected | This driver has powerful abilities |
| cpuz.sys | `f310b453ac562f2c53d30aa6e35506bb` | Detected | This driver has powerful abilities |
| cpuz.sys | `f3d14fcdb86db8d75416ce173c6061af` | Detected | This driver has powerful abilities |
| cpuz.sys | `f60a9b88c6ff07d4990d8653d0025683` | **Unsuccessful** | We can't look inside this driver |
| ene.sys | `fd80c3d38669b302de4b4b736941c0d1` | Detected | This driver has powerful abilities |
| cpuz.sys | `fe820a5f99b092c3660762c6fc6c64e0` | Detected | This driver has powerful abilities |

### Batch 31

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| RTCore64.sys | `027e10a5048b135862d638b9085d1402` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `0395b4e0eb21693590ad1cfdf7044b8b` | Detected | This driver has powerful abilities |
| libnicm.sys | `0703c1e07186cb98837a2ae76f50d42e` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `0752f113d983030939b4ab98b0812cf0` | Detected | This driver has powerful abilities |
| libnicm.sys | `0809f48fd30845d983d569b847fa83cf` | Detected | This driver has powerful abilities |
| TmComm.sys | `085d3423f3c12a17119920f1a293ab4d` | Detected | This driver has powerful abilities |
| TmComm.sys | `08bac71557df8a9b1381c8c165f64520` | Detected | This driver has powerful abilities |
| RTCore64.sys | `08c1bce6627764c9f8c79439555c5636` | Detected | This driver has powerful abilities |
| TmComm.sys | `09927915aba84c8acd91efdaac674b86` | Detected | This driver has powerful abilities |
| sandra.sys | `0be4a11bc261f3cd8b4dbfebee88c209` | **Unsuccessful** | We can't look inside this driver |
| RTCore64.sys | `0be80db5d9368fdb29fe9d9bfdd02e7c` | Detected | This driver has powerful abilities |
| RTCore64.sys | `0d5774527af6e30905317839686b449d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `0d992b69029d1f23a872ff5a3352fb5b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `0ec361f2fba49c73260af351c39ff9cb` | Detected | This driver has powerful abilities |
| procexp.Sys | `0ef05030abd55ba6b02faa2c0970f67f` | Detected | This driver has powerful abilities |
| RTCore64.sys | `0fc2653b1c45f08ca0abd1eb7772e3c0` | Detected | This driver has powerful abilities |
| TmComm.sys | `113056ec5c679b6f74c9556339ebf962` | Detected | This driver has powerful abilities |
| rwdrv.sys | `1276f735d22cf04676a719edc6b0df18` | Detected | This driver has powerful abilities |
| RTCore64.sys | `1440c0da81c700bd61142bc569477d81` | Detected | This driver has powerful abilities |
| TmComm.sys | `148bd10da8c8d64928a213c7bf1f2fca` | Detected | This driver has powerful abilities |
| SANDRA.sys | `1610342659cb8eb4a0361dbc047a2221` | Detected | This driver has powerful abilities |
| RTCore64.sys | `18439fe2aaeddfd355ef88091cb6c15f` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `1b32c54b95121ab1683c7b83b2db4b96` | Detected | This driver has powerful abilities |
| libnicm.sys | `1bd38ac06ef8709ad23af666622609c9` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `1c4acf27317a2b5eaedff3ce6094794d` | Detected | This driver has powerful abilities |
| libnicm.sys | `1c591efa8660d4d36a75db9b82474174` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `1c61eb82f1269d8d6be8de2411133811` | Detected | This driver has powerful abilities |
| kEvP64.sys | `1c9001dcd34b4db414f0c54242fedf49` | Detected | This driver has powerful abilities |
| nscm.sys | `1cb26adeca26aefb5a61065e990402da` | Detected | This driver has powerful abilities |
| LHA.sys | `1d768959aaa194d60e4524ce47708377` | Detected | This driver has powerful abilities |
| TmComm.sys | `1db988eb9ac5f99756c33b91830a9cf6` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `1ed043249c21ab201edccb37f1d40af9` | Detected | This driver has powerful abilities |
| kEvP64.sys | `20125794b807116617d43f02b616e092` | Detected | This driver has powerful abilities |
| libnicm.sys | `20afd54ca260e2bf6589fac72935fecf` | Detected | This driver has powerful abilities |
| libnicm.sys | `21e72a43aedefcd70ca8999cc353b51b` | Detected | This driver has powerful abilities |
| sandra.sys | `230fd3749904ca045ea5ec0aa14006e9` | Detected | This driver has powerful abilities |
| nscm.sys | `2348508499406dec3b508f349949cb51` | Detected | This driver has powerful abilities |
| kEvP64.sys | `23b807c09b9b6ea85ed5c508aab200b7` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `23cf3da010497eb2bf39a5c5a57e437c` | Detected | This driver has powerful abilities |
| RTCore64.sys | `24061b0958874c1cb2a5a8e9d25482d4` | Detected | This driver has powerful abilities |
| rwdrv.sys | `257483d5d8b268d0d679956c7acdf02d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `260eef181a9bf2849bfec54c1736613b` | Detected | This driver has powerful abilities |
| nscm.sys | `270052c61f4de95ebfbf3a49fb39235f` | Detected | This driver has powerful abilities |
| TmComm.sys | `28d6b138adc174a86c0f6248d8a88275` | Detected | This driver has powerful abilities |
| TmComm.sys | `29122f970a9e766ef01a73e0616d68b3` | Detected | This driver has powerful abilities |
| kEvP64.sys | `2a5ccd95292f03f0dd4899d18b55b428` | Detected | This driver has powerful abilities |
| kEvP64.sys | `2c1045bb133b7c9f5115e7f2b20c267a` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `2cc65e805757cfc4f87889cdceb546cd` | Detected | This driver has powerful abilities |
| RTCore64.sys | `2d8e4f38b36c334d0a32a7324832501d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `2d91d45cd09dfc3f8e89da1c261fd1ac` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `2da209dde8188076a9579bd256dc90d0` | Detected | This driver has powerful abilities |
| TmComm.sys | `2ddd3c0e23bc0fd63702910c597298b4` | Detected | This driver has powerful abilities |
| TmComm.sys | `2e1f8a2a80221deb93496a861693c565` | Detected | This driver has powerful abilities |
| procexp.Sys | `2e219df70fccb79351f0452cba86623e` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `2e5f016ff9378be41fe98fa62f99b12d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `2e887e52e45bba3c47ccd0e75fc5266f` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `2f1ebc14bd8a29b89896737ca4076002` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `300c5b1795c9b6cc1bc4d7d55c7bbe85` | Detected | This driver has powerful abilities |
| procexp.Sys | `318e309e11199ec69d8928c46a4d901b` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `31a4631d77b2357ac9618e2a60021f11` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `34069a15ae3aa0e879cd0d81708e4bcc` | Detected | This driver has powerful abilities |
| TmComm.sys | `34686a4b10f239d781772e9e94486c1a` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `349fa788a4a7b57e37e426aca9b736d5` | Detected | This driver has powerful abilities |
| libnicm.sys | `34a7fab63a4ed5a0b61eb204828e08e5` | Detected | This driver has powerful abilities |
| nscm.sys | `353e5d424668d785f13c904fde3bac84` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `361a598d8bb92c13b18abb7cac850b01` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `3651a6990fe38711ebb285143f867a43` | Detected | This driver has powerful abilities |
| RTCore64.sys | `3a7c69293fcd5688cc398691093ec06a` | Detected | This driver has powerful abilities |
| RTCore64.sys | `3aacaa62758fa6d178043d78ba89bebc` | Detected | This driver has powerful abilities |
| kEvP64.sys | `3ae11bde32cdbd8637124ada866a5a7e` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `3dbf69f935ea48571ea6b0f5a2878896` | Detected | This driver has powerful abilities |
| TmComm.sys | `3e4a1384a27013ab7b767a88b8a1bd34` | Detected | This driver has powerful abilities |
| TmComm.sys | `3e796eb95aca7e620d6a0c2118d6871b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `3ecd3ca61ffc54b0d93f8b19161b83da` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `3f39f013168428c8e505a7b9e6cba8a2` | Detected | This driver has powerful abilities |
| libnicm.sys | `41339c852c6e8e4c94323f500c87a79c` | Detected | This driver has powerful abilities |
| TmComm.sys | `42132c7a755064f94314b01afb80e73c` | Detected | This driver has powerful abilities |
| libnicm.sys | `46cae59443ae41f4dbb42e050a9b501a` | Detected | This driver has powerful abilities |
| TmComm.sys | `46edb648c1b5c3abd76bd5e912dac026` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `477e02a8e31cde2e76a8fb020df095c2` | Detected | This driver has powerful abilities |
| RTCore64.sys | `483abeee17e4e30a760ec8c0d6d31d6d` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `490b1f404c4f31f4538b36736c990136` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `4a06bcd96ef0b90a1753a805b4235f28` | Detected | This driver has powerful abilities |
| nscm.sys | `4a23e0f2c6f926a41b28d574cbc6ac30` | Detected | This driver has powerful abilities |
| RwDrv.sys | `4ad30223df1361726ff64417f8515272` | Detected | This driver has powerful abilities |
| RTCore64.sys | `4b194021d6bd6650cbd1aed9370b2329` | Detected | This driver has powerful abilities |
| RTCore64.sys | `4b60ef388071e0baf299496e3d6590ae` | Detected | This driver has powerful abilities |
| TmComm.sys | `4c6d311e0b13c4f469f717db4ab4d0e7` | Detected | This driver has powerful abilities |
| nscm.sys | `4c76554d9a72653c6156ca0024d21a8e` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `4d99d02f49e027332a0a9c31c674e13b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `4e4b9bdcc6b8d97828ae1972d750a08d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `4eb4069c230a5dc40cd5d60d2cb3e0d0` | Detected | This driver has powerful abilities |
| kEvP64.sys | `4ff880566f22919ed94ffae215d39da5` | Detected | This driver has powerful abilities |
| RTCore64.sys | `515c75d77c64909690c18c08ef3fc310` | Detected | This driver has powerful abilities |
| MsIo64.sys | `55a7c51dc2aa959c41e391db8f6b8b4f` | Detected | This driver has powerful abilities |
| libnicm.sys | `55c36d43dd930069148008902f431ea5` | Detected | This driver has powerful abilities |
| MsIo64.sys | `564d84a799db39b381a582a0b2f738c4` | Detected | This driver has powerful abilities |
| TmComm.sys | `569676d3d45b0964ac6dd0815be8ff8c` | Detected | This driver has powerful abilities |
| TmComm.sys | `58a92520dda53166e322118ee0503364` | Detected | This driver has powerful abilities |
| RTCore64.sys | `592065b29131af32aa18a9e546be9617` | Detected | This driver has powerful abilities |
| TmComm.sys | `59f6320772a2e6b0b3587536be4cc022` | Detected | This driver has powerful abilities |
| TmComm.sys | `5a615f4641287e5e88968f5455627d45` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `5adebdb94abb4c76dad2b7ecb1384a9d` | **Unsuccessful** | We can't look inside this driver |
| RTCore64.sys | `5b1e1a9dade81f1e80fdc0a2d3f9006e` | Detected | This driver has powerful abilities |
| nscm.sys | `5bb840db439eb281927588dbce5f5418` | Detected | This driver has powerful abilities |
| nscm.sys | `5c4df33951d20253a98aa7b5e78e571a` | Detected | This driver has powerful abilities |
| libnicm.sys | `5dd25029499cd5656927e9c559955b07` | Detected | This driver has powerful abilities |
| sandra.sys | `5efbbfcc6adac121c8e2fe76641ed329` | Detected | This driver has powerful abilities |
| nscm.sys | `5f4a232d92480a1bebbe025ef64dc760` | Detected | This driver has powerful abilities |
| RwDrv.sys | `60e84516c6ec6dfdae7b422d1f7cab06` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `6126065af2fc2639473d12ee3c0c198e` | Detected | This driver has powerful abilities |
| MsIo64.sys | `61b068b10abfa0776f3b96a208d75bf9` | Detected | This driver has powerful abilities |
| RTCore64.sys | `61e8367fb57297a949c9a80c2e0e5a38` | Detected | This driver has powerful abilities |
| TmComm.sys | `62eed4173c566a248531fb6f20a5900d` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `63e333d64a8716e1ae59f914cb686ae8` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `64efbffaa153b0d53dc1bccda4279299` | Detected | This driver has powerful abilities |
| procexp.Sys | `659a59d7e26b7730361244e12201378e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `6691e873354f1914692df104718eebad` | Detected | This driver has powerful abilities |
| RTCore64.sys | `680dcb5c39c1ec40ac3897bb3e9f27b9` | Detected | This driver has powerful abilities |
| libnicm.sys | `6822566b28be75b2a76446a57064369f` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `68dde686d6999ad2e5d182b20403240b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `69ac6165912cb263a656497cc70155e6` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `69ba501a268f09f694ff0e8e208aa20e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `6a094d8e4b00dd1d93eb494099e98478` | Detected | This driver has powerful abilities |
| libnicm.sys | `6ae9d25e02b54367a4e93c2492b8b02e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `6b16512bffe88146a7915f749bd81641` | Detected | This driver has powerful abilities |
| procexp.Sys | `6b3abe55c4d39e305a11b4d1091dfaac` | **Unsuccessful** | We can't look inside this driver |
| NTIOLib.sys | `6cce5bb9c8c2a8293df2d3b1897941a2` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `6d97ee5b3300d0f7fa359f2712834c40` | Detected | This driver has powerful abilities |
| TmComm.sys | `6e25148bb384469f3d5386dc5217548a` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `6f5d54ab483659ac78672440422ae3f1` | Detected | This driver has powerful abilities |
| RTCore64.sys | `6fa271b6816affaef640808fc51ac8af` | Detected | This driver has powerful abilities |
| RTCore64.sys | `6fb3d42a4f07d8115d59eb2ea6504de5` | Detected | This driver has powerful abilities |
| procexp.Sys | `6ff59faea912903af0ba8e80e58612bc` | Detected | This driver has powerful abilities |
| RTCore64.sys | `700e9902b0a28979724582f116288bad` | Detected | This driver has powerful abilities |
| RTCore64.sys | `70196d88c03f2ea557281b24dad85de5` | Detected | This driver has powerful abilities |
| RTCore64.sys | `70c2c29643ee1edd3bbcd2ef1ffc9a73` | Detected | This driver has powerful abilities |
| RTCore64.sys | `710b290a00598fbb1bcc49b30174b2c9` | Detected | This driver has powerful abilities |
| nscm.sys | `71858fa117e6f3309606d5cdb57e6e09` | Detected | This driver has powerful abilities |
| nscm.sys | `71fffc05cff351a6f26f78441cfebe26` | Detected | This driver has powerful abilities |
| RTCore64.sys | `72acbdd8fac58b71b301980eab3ebfc8` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `736c4b85ce346ddf3b49b1e3abb4e72a` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `73a40e29f61e5d142c8f42b28a351190` | Detected | This driver has powerful abilities |
| RwDrv.sys | `7437d4070b5c018e05354c179f1d5e2a` | Detected | This driver has powerful abilities |
| LHA.sys | `748cf64b95ca83abc35762ad2c25458f` | Detected | This driver has powerful abilities |
| nscm.sys | `750d1f07ea9d10b38a33636036c30cca` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `79483cb29a0c428e1362ec8642109eee` | Detected | This driver has powerful abilities |
| RTCore64.sys | `79b8119b012352d255961e76605567d6` | Detected | This driver has powerful abilities |
| libnicm.sys | `7a6a6d6921cd1a4e1d61f9672a4560d6` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `7b43dfd84de5e81162ebcfafb764b769` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `7c22b7686c75a2bb7409b3c392cc791a` | Detected | This driver has powerful abilities |
| RTCore64.sys | `7c40ec9ed020cc9404de8fe3a5361a09` | Detected | This driver has powerful abilities |
| kEvP64.sys | `7e7e3f5532b6af24dcc252ac4b240311` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `7ed6030f14e66e743241f2c1fa783e69` | Detected | This driver has powerful abilities |
| libnicm.sys | `7eeb4c0cb786a409b94066986addf315` | Detected | This driver has powerful abilities |
| RTCore64.sys | `7f7b8cde26c4943c9465e412adbb790f` | Detected | This driver has powerful abilities |
| kEvP64.sys | `81b72492d45982cd7a4a138676329fd6` | Detected | This driver has powerful abilities |
| nscm.sys | `81df475ab8d37343f0ad2a55b1397a8f` | Detected | This driver has powerful abilities |
| RTCore64.sys | `821adf5ba68fd8cc7f4f1bc915fe47de` | Detected | This driver has powerful abilities |
| nscm.sys | `8291dcbcbccc2ce28195d04ac616a1b5` | Detected | This driver has powerful abilities |
| SANDRA.sys | `84b17daba8715089542641990c1ea3c2` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `84ba7af6ada1b3ea5efb9871a0613fc6` | Detected | This driver has powerful abilities |
| TmComm.sys | `8580165a2803591e007380db9097bbcc` | Detected | This driver has powerful abilities |
| TmComm.sys | `85e606523ce390f7fcd8370d5f4b812a` | Detected | This driver has powerful abilities |
| RTCore64.sys | `86635fdc8e28957e6c01fc483fe7b020` | Detected | This driver has powerful abilities |
| MsIo64.sys | `8663ab852d5194d55f37dc68789c9f0b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `880611326b768c4922e9da8a8effc582` | Detected | This driver has powerful abilities |
| procexp.Sys | `880686bceaf66bfde3c80569eb1ebfa7` | Detected | This driver has powerful abilities |
| MsIo64.sys | `88a6d84f4f1cc188741271ac1999a4e9` | Detected | This driver has powerful abilities |
| RTCore64.sys | `8a108158431e9a7d08e330fd7a46d175` | Detected | This driver has powerful abilities |
| TmComm.sys | `8cb2ffb8bb0bbf8cd0dd685611854637` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `8d63e1a9ff4cafee1af179c0c544365c` | Detected | This driver has powerful abilities |
| procexp.Sys | `8e78ab9b9709bafb11695a0a6eddeff9` | Detected | This driver has powerful abilities |
| RwDrv.sys | `903c149851e9929ec45daefc544fcd99` | Detected | This driver has powerful abilities |
| procexp.Sys | `90f8c1b76f786814d03ef4c51d4abb6d` | Detected | This driver has powerful abilities |
| RTCore64.sys | `925ee3f3227c3b63e141ba16bd83f024` | Detected | This driver has powerful abilities |
| procexp.Sys | `92927c47d6ff139c9b19674c9d0088f6` | Detected | This driver has powerful abilities |
| nscm.sys | `936729b8dc2282037bc1504c2680e3ad` | Detected | This driver has powerful abilities |
| TmComm.sys | `949ef0df929a71d6cc77494dfcb1ddeb` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `95e4c7b0384da89dce8ea6f31c3613d9` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `9638f265b1ddd5da6ecdf5c0619dcbe6` | Detected | This driver has powerful abilities |
| rwdrv.sys | `9650db2ef0a44984845841ab24972ced` | Detected | This driver has powerful abilities |
| RwDrv.sys | `969f1d19449dc5c2535dd5786093f651` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `96b463b6fa426ae42c414177af550ba2` | Detected | This driver has powerful abilities |
| RTCore64.sys | `96c850e53caca0469e1c4604e6c1aad1` | Detected | This driver has powerful abilities |
| procexp.Sys | `97e3a44ec4ae58c8cc38eefc613e950e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `98583b2f2efe12d2a167217a3838c498` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `992ded5b623be3c228f32edb4ca3f2d2` | Detected | This driver has powerful abilities |
| TmComm.sys | `996ded363410dfd38af50c76bd5b4fbc` | Detected | This driver has powerful abilities |
| procexp.Sys | `9982da703f13140997e137b1e745a2e3` | Detected | This driver has powerful abilities |
| sandra.sys | `9a237fa07ce3ed06ea924a9bed4a6b99` | Detected | This driver has powerful abilities |
| RTCore64.sys | `9a5a35112c4f8016abcc6363b44d3385` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `9aa7ed7809eec0d8bc6c545a1d18107a` | Detected | This driver has powerful abilities |
| TmComm.sys | `9af5ae780b6a9ea485fa15f28ddb20a7` | Detected | This driver has powerful abilities |
| procexp.Sys | `9b9d367cb53df0a2e0850760c840d016` | Detected | This driver has powerful abilities |
| procexp.Sys | `9beecfb3146f19400880da61476ef940` | Detected | This driver has powerful abilities |
| RTCore64.sys | `9d884ecd3b6c3f2509851ea15ffefbef` | Detected | This driver has powerful abilities |
| nscm.sys | `a1547e8b2ca0516d0d9191a55b8536c0` | Detected | This driver has powerful abilities |
| TmComm.sys | `a31246180e61140ad7ff9dd7edf1f6a1` | Detected | This driver has powerful abilities |
| RTCore64.sys | `a5afd20e34bcd634ebd25b3ab2ff3403` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `a711e6ab17802fabf2e69e0cd57c54cd` | Detected | This driver has powerful abilities |
| procexp.Sys | `a91a1bc393971a662a3210dac8c17dfd` | Detected | This driver has powerful abilities |
| RTCore64.sys | `aa55dd14064cb808613d09195e3ba749` | Detected | This driver has powerful abilities |
| RTCore64.sys | `aa9adcf64008e13d7e68b56fdd307ead` | Detected | This driver has powerful abilities |
| libnicm.sys | `aae268c4b593156bdae25af5a2a4af21` | Detected | This driver has powerful abilities |
| procexp.Sys | `ad03f225247b58a57584b40a4d1746d3` | Detected | This driver has powerful abilities |
| TmComm.sys | `ad866d83b4f0391aecceb4e507011831` | Detected | This driver has powerful abilities |
| RTCore64.sys | `ada5f19423f91795c0372ff39d745acf` | Detected | This driver has powerful abilities |
| RTCore64.sys | `adc1e141b57505fd011bc1efb1ae6967` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `b0baac4d6cbac384a633c71858b35a2e` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `b32497762d916dba6c827e31205b67dd` | Detected | This driver has powerful abilities |
| RTCore64.sys | `b418293e25632c5f377bf034bb450e57` | Detected | This driver has powerful abilities |
| procexp.Sys | `b79475c4783efdd8122694c6b5669a79` | Detected | This driver has powerful abilities |
| procexp.Sys | `b7ca4c32c844df9b61634052ae276387` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `b89b097b8b8aecb8341d05136f334ebb` | Detected | This driver has powerful abilities |
| RTCore64.sys | `b971b79bdca77e8755e615909a1c7a9f` | Detected | This driver has powerful abilities |
| RTCore64.sys | `b994110f069d197222508a724d8afdac` | Detected | This driver has powerful abilities |
| nscm.sys | `ba21bfa3d05661ba216873a9ef66a6e2` | Detected | This driver has powerful abilities |
| nscm.sys | `ba2c0fa201c74621cddd8638497b3c70` | Detected | This driver has powerful abilities |
| libnicm.sys | `bafd6bad121e42f940a0b8abc587eadf` | Detected | This driver has powerful abilities |
| RTCore64.sys | `bc5366760098dc14ec00ae36c359f42b` | Detected | This driver has powerful abilities |
| RTCore64.sys | `bcd60bf152fdec05cd40562b466be252` | Detected | This driver has powerful abilities |
| nscm.sys | `bd5d4d07ae09e9f418d6b4ac6d9f2ed5` | Detected | This driver has powerful abilities |
| procexp.Sys | `bf74d0706f5ab9c34067192260f4efb0` | Detected | This driver has powerful abilities |
| TmComm.sys | `c006d1844f20b91d0ea52bf32d611f30` | Detected | This driver has powerful abilities |
| NTIOLib_X64.sys, NTIOLib.sys | `c02f70960fa934b8defa16a03d7f6556` | Detected | This driver has powerful abilities |
| procexp.Sys | `c06dda757b92e79540551efd00b99d4b` | Detected | This driver has powerful abilities |
| libnicm.sys | `c1fce7aac4e9dd7a730997e2979fa1e2` | Detected | This driver has powerful abilities |
| RwDrv.sys | `c2585e2696e21e25c05122e37e75a947` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `c3fea895fe95ea7a57d9f4d7abed5e71` | Detected | This driver has powerful abilities |
| TmComm.sys | `c42caa9cdcc50c01cb2fed985a03fe23` | Detected | This driver has powerful abilities |
| RTCore64.sys | `c475c7d0f2d934f150b6c32c01479134` | Detected | This driver has powerful abilities |
| RTCore64.sys | `c508d28487121828c3a1c2b57acb05be` | Detected | This driver has powerful abilities |
| procexp.Sys | `c56a9ed0192c5a2b39691e54f2132a2f` | Detected | This driver has powerful abilities |
| procexp.Sys | `c69c292e0b76b25a5fa0e16136770e11` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `c6f8983dd3d75640c072a8459b8fa55a` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `c796a92a66ec725b7b7febbdc13dc69b` | **Unsuccessful** | We can't look inside this driver |
| SANDRA.sys | `c842827d4704a5ef53a809463254e1cc` | Detected | This driver has powerful abilities |
| nscm.sys | `c8f88ca47b393da6acf87fa190e81333` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `ca6931fcbc1492d7283aa9dc0149032e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `cb22776d06f1e81cc87faeb0245acde8` | Detected | This driver has powerful abilities |
| nscm.sys | `ce65b7adcf954eb36df62ea3d4a628c7` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `ce67e51b8c0370d1bfe421b79fa8b656` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `cebf532d1e3c109418687cb9207516ad` | **Unsuccessful** | We can't look inside this driver |
| procexp.Sys | `cec257dcac9e708cefb17f8984dd0a70` | Detected | This driver has powerful abilities |
| libnicm.sys | `cfad9185ffcf5850b5810c28b24d5fc8` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `d0a5f9ace1f0c459cef714156db1de02` | Detected | This driver has powerful abilities |
| nscm.sys | `d1440503d1528c55fdc569678a663667` | Detected | This driver has powerful abilities |
| RTCore64.sys | `d424f369f7e010249619f0ecbe5f3805` | Detected | This driver has powerful abilities |
| libnicm.sys | `d48f681f70e19d2fa521df63bc72ab9e` | Detected | This driver has powerful abilities |
| RTCore64.sys | `d5e76d125d624f8025d534f49e3c4162` | Detected | This driver has powerful abilities |
| RTCore64.sys | `d63c9c1a427a134461258b7b8742858f` | Detected | This driver has powerful abilities |
| TmComm.sys | `d6b259b2dfe80bdf4d026063accd752c` | Detected | This driver has powerful abilities |
| RTCore64.sys | `d6cc5709aca6a6b868962a6506d48abc` | Detected | This driver has powerful abilities |
| RTCore64.sys | `d78a29306f42d42cd48ad6bc6c6a7602` | Detected | This driver has powerful abilities |
| TmComm.sys | `d79b8b7bed8d30387c22663b24e8c191` | Detected | This driver has powerful abilities |
| sandra.sys | `d86269ba823c9ecf49a145540cd0b3df` | Detected | This driver has powerful abilities |
| procexp.Sys | `da6f7407c4656a2dbaf16a407aff1a38` | Detected | This driver has powerful abilities |
| libnicm.sys | `da7e98b23b49b7293ee06713032c74f6` | Detected | This driver has powerful abilities |
| MsIo64.sys | `dc943bf367ae77016ae399df8e71d38a` | Detected | This driver has powerful abilities |
| RTCore64.sys | `dca1c62c793f84bb2d8e41ca50efbff1` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `dd04cd3de0c19bede84e9c95a86b3ca8` | Detected | This driver has powerful abilities |
| nscm.sys | `dd38cc344d2a0da1c03e92eb4b89a193` | Detected | This driver has powerful abilities |
| TmComm.sys | `dd9596c18818288845423c68f3f39800` | Detected | This driver has powerful abilities |
| RTCore64.sys | `ddb7da975d90b2a9c9c58e1af55f0285` | Detected | This driver has powerful abilities |
| nscm.sys | `ddf2655068467d981242ea96e3b88614` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `de4001f89ed139d1ed6ae5586d48997a` | **Unsuccessful** | We can't look inside this driver |
| MsIo64.sys | `de711decdd763a73098372f752bf5a1c` | Detected | This driver has powerful abilities |
| TmComm.sys | `df9953fa93e1793456a8d428ba7e5700` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `e1ebc6c5257a277115a7e61ee3e5e42f` | **Unsuccessful** | We can't look inside this driver |
| TmComm.sys | `e28ce623e3e5fa1d2fe16c721efad4c2` | Detected | This driver has powerful abilities |
| SANDRA.sys | `e36f6f7401ae11e11f69d744703914db` | Detected | This driver has powerful abilities |
| TmComm.sys | `e3aaa0c1c3a5e99eb9970ebe4b5a3183` | Detected | This driver has powerful abilities |
| procexp.Sys | `e4a0bba88605d4c07b58a2cc3fac0fe9` | Detected | This driver has powerful abilities |
| procexp.Sys | `e6cb1728c50bd020e531d19a14904e1c` | Detected | This driver has powerful abilities |
| RTCore64.sys | `e6ea0e8d2edcc6cad3c414a889d17ac4` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `e9a30edef1105b8a64218f892b2e56ed` | Detected | This driver has powerful abilities |
| nscm.sys | `eb61616a7bc58e3f5b8cf855d04808c3` | Detected | This driver has powerful abilities |
| RTCore64.sys | `ecdc79141b7002b246770d01606504f2` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `edbf206c27c3aa7d1890899dffcc03ec` | Detected | This driver has powerful abilities |
| procexp.Sys | `eeb8e039f6d942538eb4b0252117899a` | Detected | This driver has powerful abilities |
| RTCore64.sys | `ef5ba21690c2f4ba7e62bf022b2df1f7` | Detected | This driver has powerful abilities |
| libnicm.sys | `f026460a7a720d0b8394f28a1f9203dc` | Detected | This driver has powerful abilities |
| NBIOLib_X64.sys, NTIOLib.sys | `f2f728d2f69765f5dfda913d407783d2` | Detected | This driver has powerful abilities |
| TmComm.sys | `f33c3f08536f988aac84d72d83b139a6` | Detected | This driver has powerful abilities |
| RTCore64.sys | `f4b2580cf0477493908b7ed81e4482f8` | Detected | This driver has powerful abilities |
| TmComm.sys | `f4b7b84a6828d2f9205b55cf8cfc7742` | Detected | This driver has powerful abilities |
| TmComm.sys | `f51065667fb127cf6de984daea2f6b24` | Detected | This driver has powerful abilities |
| nscm.sys | `f56f30ac68c35dd4680054cdfd8f3f00` | Detected | This driver has powerful abilities |
| TmComm.sys | `f65e545771fd922693f0ec68b2141012` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `f66b96aa7ae430b56289409241645099` | Detected | This driver has powerful abilities |
| rwdrv.sys | `f7a09ac4a91a6390f8d00bf09f53ae37` | Detected | This driver has powerful abilities |
| NTIOLib.sys | `f7cbbb5eb263ec9a35a1042f52e82ca4` | Detected | This driver has powerful abilities |
| iQVW64.SYS | `f7d963c14a691a022301afa31de9ecef` | Detected | This driver has powerful abilities |
| RwDrv.sys | `f853abe0dc162601e66e4a346faed854` | Detected | This driver has powerful abilities |
| RTCore64.sys | `f8fe655b7d63dbdc53b0983a0d143028` | Detected | This driver has powerful abilities |
| procexp.Sys | `f9d04e99e4cab90973226a4555bc6d57` | Detected | This driver has powerful abilities |
| libnicm.sys | `fb7637cfe8562095937f4d6cff420784` | Detected | This driver has powerful abilities |
| libnicm.sys | `fc6dadb97bd3b7a61d06f20d0d2e1bac` | Detected | This driver has powerful abilities |
| procexp.Sys | `fea9319d67177ed6f36438d2bd9392fb` | **Unsuccessful** | We can't look inside this driver |

### Batch 32

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| bedaisy.sys | `00685003005b0b437af929f0499545e4` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `02a1d77ef13bd41cad04abcce896d0b9` | Detected | This driver has powerful abilities |
| bedaisy.sys | `0420fa6704fd0590c5ce7176fdada650` | Detected | This driver has powerful abilities |
| bedaisy.sys | `0797bb21d7a0210fedf4f3533ee82494` | Detected | This driver has powerful abilities |
| viragt64.sys | `08e06b839499cb4b752347399db41b57` | Detected | This driver has powerful abilities |
| bedaisy.sys | `0ccc4e9396e0be9c4639faec53715831` | Detected | This driver has powerful abilities |
| vmdrv.sys | `0e625b7a7c3f75524e307b160f8db337` | Detected | This driver does more than expected |
| bedaisy.sys | `100fe0bc0c183d16e1f08d1a2ad624a8` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `154fd286c96665946d55a7d49923ad7e` | Detected | This driver has powerful abilities |
| bedaisy.sys | `1b2e3b7f2966f2f6e6a1bb89f97228e5` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `1c31d4e9ad2d2b5600ae9d0c0969fe59` | Detected | This driver has powerful abilities |
| bedaisy.sys | `2315a8919cfb167e718d8c788ed3ceca` | Detected | This driver has powerful abilities |
| viragt64.sys | `25ebe6f757129adbe78ec312a5f1800b` | Detected | This driver has powerful abilities |
| bedaisy.sys | `2a2867e1f323320fdeef40c1da578a9a` | Detected | This driver has powerful abilities |
| viragt64.sys | `3467b0d996251dc56a72fc51a536dd6b` | Detected | This driver has powerful abilities |
| viragt64.sys | `3ad7b36a584504b3c70b5f552ba33015` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `3b23808de1403961205352e94b8f2f9b` | Detected | This driver has powerful abilities |
| viragt64.sys | `3d5164e85d740bce0391e2b81d49d308` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `3e87e3346441539d3a90278a120766df` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `443689645455987cb347154b391f734d` | Detected | This driver has powerful abilities |
| bedaisy.sys | `57cd52ed992b634e74d2ddf9853a73b3` | Detected | This driver has powerful abilities |
| bedaisy.sys | `5e9d5c59ba1f1060f53909c129df3355` | Detected | This driver has powerful abilities |
| bedaisy.sys | `5eabc87416f59e894adfde065d0405fa` | Detected | This driver has powerful abilities |
| bedaisy.sys | `644d687c9f96c82ea2974ccacd8cd549` | Detected | This driver has powerful abilities |
| viragt64.sys | `650f6531db6fb0ed25d7fc70be35a4da` | Detected | This driver has powerful abilities |
| viragt64.sys | `688a10e87af9bcf0e40277d927923a00` | Detected | This driver has powerful abilities |
| bedaisy.sys | `6917ef5d483ed30be14f8085eaef521b` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `6beb1d8146f5a4aaa2f7b8c0c9bced30` | Detected | This driver has powerful abilities |
| vmdrv.sys | `6d67da13cf84f15f6797ed929dd8cf5d` | Detected | This driver does more than expected |
| bedaisy.sys | `729afa54490443da66c2685bd77cb1f0` | Detected | This driver has powerful abilities |
| bedaisy.sys | `7475bfea6ea1cd54029208ed59b96c6b` | Detected | This driver has powerful abilities |
| ADV64DRV.sys | `778b7feea3c750d44745d3bf294bd4ce` | Detected | This driver has powerful abilities |
| viragt64.sys | `779af226b7b72ff9d78ce1f03d4a3389` | Detected | This driver has powerful abilities |
| bedaisy.sys | `86bec99cd121b0386a5acc1c368a9d49` | Detected | This driver has powerful abilities |
| bedaisy.sys | `8aa9d47ec9a0713c56b6dec3d601d105` | Detected | This driver has powerful abilities |
| bedaisy.sys | `8bf290b5eda99fc2697373a87f4e1927` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `962a33a191dbe56915fd196e3a868cf0` | Detected | This driver has powerful abilities |
| bedaisy.sys | `9945823e9846724c70d2f8d66a403300` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `9f94028cbcf6789103cb5bb6fcef355d` | Detected | This driver has powerful abilities |
| WinFlash64.sys | `a216803d691d92acc44ac77d981aa767` | Detected | This driver has powerful abilities |
| WinFlash64.sys | `a4fda97f452b8f8705695a729f5969f7` | Detected | This driver has powerful abilities |
| bedaisy.sys | `a5deee418b7b580ca89db8a871dc1645` | Detected | This driver has powerful abilities |
| bedaisy.sys | `b17fb1ad5e880467cf7e61b1ee8e3448` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `b1b8e6b85dd03c7f1290b1a071fc79c1` | Detected | This driver has powerful abilities |
| LgCoreTemp.sys | `b94ffce20e36b2930eb3ac72f72c00d6` | Detected | This driver has powerful abilities |
| WinFlash64.sys | `bc6ff00fb3a14437c94b37ac9a2101d4` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `bce7f34912ff59a3926216b206deb09f` | Detected | This driver has powerful abilities |
| bedaisy.sys | `be5f46fd1056f02a7a241e052fa5888f` | Detected | This driver has powerful abilities |
| WinFlash64.sys | `bf2a954160cb155df0df433929e9102b` | Detected | This driver has powerful abilities |
| dcr.sys | `c24800c382b38707e556af957e9e94fd` | Detected | This driver has powerful abilities |
| bedaisy.sys | `c5d1f8ed329ebb86ddd01e414a6a1718` | Detected | This driver has powerful abilities |
| bedaisy.sys | `c607c37af638fa4eac751976a6afbaa6` | Detected | This driver has powerful abilities |
| bedaisy.sys | `c9cb486b4f652c9cfb8411803f8ed5f0` | Detected | This driver has powerful abilities |
| bedaisy.sys | `d3026938514218766cb6d3b36ccfa322` | Detected | This driver has powerful abilities |
| vmdrv.sys | `d5db81974ffda566fa821400419f59be` | Detected | This driver does more than expected |
| bedaisy.sys | `daf11013cf4c879a54ed6a86a05bee3c` | Detected | This driver has powerful abilities |
| bedaisy.sys | `def0da6c95d14f7020e533028224250e` | Detected | This driver has powerful abilities |
| VBoxDrv.sys | `e3bdb307b32b13b8f7e621e8d5cc8cd3` | Detected | This driver has powerful abilities |
| bedaisy.sys | `e4b50e44d1f12a47e18259b41074f126` | Detected | This driver has powerful abilities |
| bedaisy.sys | `e6eaee1b3e41f404c289e22df66ef66b` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `eaea9ccb40c82af8f3867cd0f4dd5e9d` | Detected | This driver has powerful abilities |
| bedaisy.sys | `eb4de413782193e824773723d790cfc4` | Detected | This driver has powerful abilities |
| bedaisy.sys | `eba6b88bc7bca21658bda9533f0bbff8` | Detected | This driver has powerful abilities |
| vboxdrv.sys | `ee91da973bebe6442527b3d1abcc3c80` | Detected | This driver has powerful abilities |
| bedaisy.sys | `f670d1570c75ab1d8e870c1c6e3baba1` | Detected | This driver has powerful abilities |
| bedaisy.sys | `f7edd110de10f9a50c2922f1450819aa` | Detected | This driver has powerful abilities |

### Batch 33

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| AMDRyzenMasterDriver.sys | `013719e840e955c2e4cd9d18c94a2625` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `0490f5961e0980792f5cb5aedf081dd7` | Detected | This driver has powerful abilities |
| asio.sys | `07efb8259b42975d502a058db8a3fd21` | Detected | This driver has powerful abilities |
| asio.sys | `09672532194b4bff5e0f7a7d782c7bf2` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `0be5c6476dd58072c93af4fca62ee4b3` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `0dff47f3b14fb1c1bad47cc517f0581a` | Detected | This driver has powerful abilities |
| asio.sys | `0f0ffd1d5eed08cce0eee756b3dfc8b9` | Detected | This driver has powerful abilities |
| asmmap64.sys | `116dd55eef8843d7c526eb17a932822f` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `119f0656ab4bb872f79ee5d421e2b9f9` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `130c5aec46bdec8d534df7222d160fdb` | Detected | This driver has powerful abilities |
| AsUpIO.sys, asio.sys | `1392b92179b07b672720763d9b1028a5` | Detected | This driver has powerful abilities |
| ALSysIO64.sys | `13dda15ef67eb265869fc371c72d6ef0` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `13ee349c15ee5d6cf640b3d0111ffc0e` | Detected | This driver has powerful abilities |
| asio.sys | `1414629b1ee93d2652ff49b2eb829940` | Detected | This driver has powerful abilities |
| asio.sys | `19f32bf24b725f103f49dc3fa2f4f0bd` | Detected | This driver has powerful abilities |
| AsrDrv101.sys | `1a234f4643f5658bab07bfa611282267` | Detected | This driver has powerful abilities |
| asio.sys | `1ce19950e23c975f677b80ff59d04fae` | Detected | This driver has powerful abilities |
| asio.sys | `1dc94a6a82697c62a04e461d7a94d0b0` | Detected | This driver has powerful abilities |
| Agent64.sys | `1ed08a6264c5c92099d6d1dae5e8f530` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `1f7b2a00fe0c55d17d1b04c5e0507970` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `24156523b923fd9dcfdd0ac684dcdb20` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `2503c4cf31588f0b011eb992ca3ee7ff` | Detected | This driver has powerful abilities |
| asio.sys | `272446de15c63095940a3dad0b426f21` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `28463a6a70f9a686a45934f6559b9b17` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `2971d4ee95f640d2818e38d8877c8984` | Detected | This driver has powerful abilities |
| Agent64.sys | `29ccff428e5eb70ae429c3da8968e1ec` | Detected | This driver has powerful abilities |
| asio.sys | `2b4e66fac6503494a2c6f32bb6ab3826` | Detected | This driver has powerful abilities |
| asio.sys | `2ca1044a04cb2f0ce5bd0a5832981e04` | Detected | This driver has powerful abilities |
| asmmap64.sys | `2db34edd17d3a8da7105a19c95a3dd68` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `304f7b25251e688516aa452411c0d439` | Detected | This driver has powerful abilities |
| asio.sys | `336350017860735c40e8c1d10c70d70d` | Detected | This driver has powerful abilities |
| asio.sys | `370a4ca29a7cf1d6bc0744afc12b236c` | Detected | This driver has powerful abilities |
| asio.sys | `40f39a98fb513411dacdfc5b2d972206` | Detected | This driver has powerful abilities |
| asmmap64.sys | `4c016fd76ed5c05e84ca8cab77993961` | Detected | This driver has powerful abilities |
| asio.sys | `517d484bdbad4637188ec7a908335b86` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `530feb1e37831302f58b7c219be6b844` | Detected | This driver has powerful abilities |
| asio.sys | `57665e7128f099b6c1b3f94ae7a33bb0` | Detected | This driver has powerful abilities |
| asio.sys | `598f8fb2317350e5f90b7bd16baf5738` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `5f463e27d90035be365077d1d1ebb3d7` | Detected | This driver has powerful abilities |
| asio.sys | `663f2fb92608073824ee3106886120f3` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `678609bad75014aa3bac03a8fcc9ba2e` | Detected | This driver has powerful abilities |
| asio.sys | `67e03f83c503c3f11843942df32efe5a` | Detected | This driver has powerful abilities |
| asio.sys | `68726474c69b738eac3a62e06b33addc` | Detected | This driver has powerful abilities |
| asio.sys | `6a10758eca7544ed9c23fc3027fdd147` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `6ab7b8ef0c44e7d2d5909fdb58d37fa5` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `6b53c79248a6699da703c4c3ff9d4a7e` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `7331720a5522d5cd972623326cf87a3f` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `73fc2954829a49fc8eb178b000d10120` | Detected | This driver has powerful abilities |
| AsrAutoChkUpdDrv.sys | `75d6c3469347de1cdfa3b1b9f1544208` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `785045f8b25cd2e937ddc6b09debe01a` | Detected | This driver has powerful abilities |
| asio.sys | `79329e2917623181888605bc5b302711` | Detected | This driver has powerful abilities |
| asio.sys | `798de15f187c1f013095bbbeb6fb6197` | Detected | This driver has powerful abilities |
| asmmap64.sys | `7b4d08d2017ac06689d422e06c43f0aa` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `7b9717c608a5f5a1c816128a609e9575` | Detected | This driver has powerful abilities |
| asio.sys | `8065a7659562005127673ac52898675f` | Detected | This driver has powerful abilities |
| Agent64.sys | `8407ddfab85ae664e507c30314090385` | Detected | This driver has powerful abilities |
| asio.sys | `85b756463ab0c000f816260d49923cde` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `91717a70db6c7beabbc004bbd9544ae6` | Detected | This driver has powerful abilities |
| asio.sys | `94cdf2cf363be5a8749670bea4db65cd` | Detected | This driver has powerful abilities |
| AsrDrv10.sys | `9b91a44a488e4d539f2e55476b216024` | Detected | This driver has powerful abilities |
| asio.sys | `9d8cb58b9a9e177ddd599791a58a654d` | Detected | This driver has powerful abilities |
| AMDPowerProfiler.sys | `a39771e8edd0e947aa92e1fef441c5f1` | Detected | This driver has powerful abilities |
| Agent64.sys | `a57b47489febc552515778dd0fd1e51c` | Detected | This driver has powerful abilities |
| asio.sys | `a82c01606dc27d05d9d3bfb6bb807e32` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `aa12c1cb47c443c6108bfe7fc1a34d98` | Detected | This driver has powerful abilities |
| ALSysIO64.sys | `afc2448b4080f695e76e059a96958cab` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `b15a6de1b4a01c73a16f158c2b6b979f` | Detected | This driver has powerful abilities |
| asio.sys | `b2e4e588ce7b993cc31c18a0721d904d` | Detected | This driver has powerful abilities |
| asio.sys | `ba23266992ad964eff6d358d946b76bd` | Detected | This driver has powerful abilities |
| ALSysIO64.sys | `ba5f0f6347780c2ed911bbf888e75bef` | Detected | This driver has powerful abilities |
| asio.sys | `bedc99bbcedaf89e2ee1aa574c5a2fa4` | Detected | This driver has powerful abilities |
| asio.sys | `bfe96411cf67edb3cee2b9894b910cd5` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `c098f8aeb67eeb2262dbf681690a9306` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `c0cb42e6a0c353e92408ea97924b88e7` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `c1ae820c7add8e4a11d3ff5e112d2662` | Detected | This driver has powerful abilities |
| amp.sys | `c533d6d64b474ffc3169a0e0fc0a701a` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `cb6173824b31a721e5cf332c75bb2473` | Detected | This driver has powerful abilities |
| asio.sys | `d5556c54c474cf0bff25804bfbe788d3` | Detected | This driver has powerful abilities |
| ALSysIO64.sys | `d9aafc513be1c4c57b9f9827e986039c` | Detected | This driver has powerful abilities |
| Agent64.sys | `ddc2ffe0ab3fcd48db898ab13c38d88d` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `df5f8e118a97d1b38833fcdf7127ab29` | Detected | This driver has powerful abilities |
| AMDPowerProfiler.sys | `e4266262a77fffdea2584283f6c4f51d` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `e5e8ecb20bc5630414707295327d755e` | Detected | This driver has powerful abilities |
| AMDPowerProfiler.sys | `e70ab7b9b9929ffd730556555045f3c6` | Detected | This driver has powerful abilities |
| asio.sys | `ea14899d1bfba397bc731770765768d1` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `ee57cbe6ec6a703678eaa6c59542ff57` | Detected | This driver has powerful abilities |
| AMDRyzenMasterDriver.sys | `f16b44cca74d3c3645e4c0a6bb5c0cb9` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `f22740ba54a400fd2be7690bb204aa08` | Detected | This driver has powerful abilities |
| amifldrv64.sys | `f41f65189b796534d8ef6bf9caa06853` | Detected | This driver has powerful abilities |
| asio.sys | `f4e1997192d5a95a38965c9e15c687fc` | Detected | This driver has powerful abilities |
| asio.sys | `f701ddcc7c51919413ddadd351ad2fef` | Detected | This driver has powerful abilities |
| asio.sys | `f8ccfbd55e9fcf655e5ac0cbe62cf5b0` | Detected | This driver has powerful abilities |
| asio.sys | `faaba75a4e3b7d328763a85f00bf8d31` | Detected | This driver has powerful abilities |
| Agent64.sys | `fe71c99a5830f94d77a8792741d6e6c7` | Detected | This driver has powerful abilities |
| asio.sys | `fef9dd9ea587f8886ade43c1befbdafe` | Detected | This driver has powerful abilities |

### Batch 34

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| AsrDrv106.sys | `12908c285b9d68ee1f39186110df0f1e` | Detected | This driver has powerful abilities |
| AsrRapidStartDrv.sys | `31469f1313871690e8dc2e8ee4799b22` | Detected | This driver has powerful abilities |
| AsrOmgDrv.sys | `4f27c09cc8680e06b04d6a9c34ca1e08` | Detected | This driver has powerful abilities |
| AsrSmartConnectDrv.sys | `56a515173b211832e20fbc64e5a0447c` | Detected | This driver has powerful abilities |
| AsrIbDrv.sys | `5bab40019419a2713298a5c9173e5d30` | Detected | This driver has powerful abilities |
| AsrSetupDrv103.sys | `5cd0ec261c8c2a39d9105fbbcad4e5b9` | Detected | This driver has powerful abilities |
| AsrDrv102.sys | `76bb1a4332666222a8e3e1339e267179` | Detected | This driver has powerful abilities |
| AsrDrv103.sys | `7c72a7e1d42b0790773efd8700e24952` | Detected | This driver has powerful abilities |
| AsrDrv106.sys | `7f9c2649000242416349e1e4f0f76955` | Detected | This driver has powerful abilities |
| AsrSetupDrv103.sys | `9226339848e359f5e4cd519bef7dcd39` | Detected | This driver has powerful abilities |
| aswVmm.sys | `a5f637d61719d37a5b4868c385e363c0` | Detected | This driver has powerful abilities |
| asrdrv104.sys | `de1cc5c266140bff9d964fab87a29421` | Detected | This driver has powerful abilities |

### Batch 35

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| BS_Def64.sys | `120b5bbb9d2eb35ff4f62d79507ea63a` | Detected | This driver has powerful abilities |
| BSMEMx64.sys | `49fe3d1f3d5c2e50a0df0f6e8436d778` | Detected | This driver has powerful abilities |
| BS_I2c64.sys | `83601bbe5563d92c1fdb4e960d84dc77` | Detected | This driver has powerful abilities |
| BS_Def64.sys | `8abbb12e61045984eda19e2dc77b235e` | Detected | This driver has powerful abilities |
| Bs_Def.sys | `a9f220b1507a3c9a327a99995ff99c82` | Detected | This driver has powerful abilities |
| BS_RCIO.sys | `ab53d07f18a9697139ddc825b466f696` | Detected | This driver has powerful abilities |
| BS_Def64.sys | `c9a293762319d73c8ee84bcaaf81b7b3` | Detected | This driver has powerful abilities |
| BS_HWMIO64_W10.sys | `d2588631d8aae2a3e54410eaf54f0679` | Detected | This driver has powerful abilities |
| BS_Flash64.sys | `f5051c756035ef5de9c4c48bacb0612b` | Detected | This driver has powerful abilities |
| BlackBoneDrv10.sys | `f7393fb917aed182e4cbef25ce8af950` | Detected | This driver has powerful abilities |

### Batch 36

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| capcom.sys | `002a58b90a589913a07012253662c98c` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `010c0e5ac584e3ab97a2daf84cf436f5` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_AMD64.sys | `054299e09cea38df2b84e6b29348b418` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `0ba6afe0ea182236f98365bd977adfdf` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `14eead4d42728e9340ec8399a225c124` | **Unsuccessful** | We can't look inside this driver |
| capcom.sys | `1f15a513abc039533ca996552ba27e51` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `2128e6c044ee86f822d952a261af0b48` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_AMD64.sys | `2509a71a02296aa65a3428ddfac22180` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `296bde4d0ed32c6069eb90c502187d0d` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `2d465b4487dc81effaa84f122b71c24f` | Detected | This driver has powerful abilities |
| capcom.sys | `394e290aff9d4e78e504cedfb2d99350` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `40bc58b7615d00eb55ad9ba700c340c1` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `42f7cc4be348c3efd98b0f1233cf2d69` | **Unsuccessful** | We can't look inside this driver |
| BSMIx64.sys | `444f538daa9f7b340cfd43974ed43690` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `4d17b32be70ef39eae5d5edeb5e89877` | Detected | This driver has powerful abilities |
| capcom.sys | `524cd77f4c100cf20af4004f740b0268` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `5970e8de1b337ca665114511b9d10806` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `6909b5e86e00b4033fedfca1775b0e33` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_AMD64.sys | `708ac9f7b12b6ca4553fd8d0c7299296` | Detected | This driver has powerful abilities |
| capcom.sys | `73c98438ac64a68e88b7b0afd11ba140` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `79f7e6f98a5d3ab6601622be4471027f` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `7a16fca3d56c6038c692ec75b2bfee15` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `7bd840ff7f15df79a9a71fec7db1243e` | **Unsuccessful** | We can't look inside this driver |
| cpuz_x64.sys | `7d46d0ddaf8c7e1776a70c220bf47524` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `825703c494e0d270f797f1ecf070f698` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `839cbbc86453960e9eb6db814b776a40` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `9007c94c9d91ccff8d7f5d4cdddcc403` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `9b359b722ac80c4e0a5235264e1e0156` | **Unsuccessful** | We can't look inside this driver |
| capcom.sys | `a346417e9ae2c17a8fbf73302eeb611d` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `aa1ed3917928f04d97d8a217fe9b5cb1` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `b2a9ac0600b12ec9819e049d7a6a0b75` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `bbe4f5f8b0c0f32f384a83ae31f49a00` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_AMD64.sys | `c1d3a6bb423739a5e781f7eee04c9cfd` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `c5f5d109f11aadebae94c77b27cb026f` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `c7a57cd4bea07dadba2e2fb914379910` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_AMD64.sys | `d1bac75205c389d6d5d6418f0457c29b` | Detected | This driver has powerful abilities |
| capcom.sys | `d4119a5cb07ce945c6549eae74e39731` | Detected | This driver has powerful abilities |
| cpuz141.sys | `db72def618cbc3c5f9aa82f091b54250` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `dd39a86852b498b891672ffbcd071c03` | Detected | This driver has powerful abilities |
| CITMDRV_AMD64.sys | `e076dadf37dd43a6b36aeed957abee9e` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `ed07f1a8038596574184e09211dfc30f` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `f778489c7105a63e9e789a02412aaa5f` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `fa173832dca1b1faeba095e5c82a1559` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `fa222bed731713904320723b9c085b11` | **Unsuccessful** | We can't look inside this driver |
| BSMI.sys | `fac8eb49e2fd541b81fcbdeb98a199cb` | Detected | This driver has powerful abilities |
| CITMDRV_IA64.sys | `fd81af62964f5dd5eb4a828543a33dcf` | **Unsuccessful** | We can't look inside this driver |
| CITMDRV_IA64.sys | `ff7b31fa6e9ab923bce8af31d1be5bb2` | **Unsuccessful** | We can't look inside this driver |

### Batch 37

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| dbutil_2_3.sys | `084bd27e151fef55b5d80025c3114d35` | Detected | This driver has powerful abilities |
| dbk64.sys | `1c294146fc77565030603878fd0106f9` | Detected | This driver has powerful abilities |
| dbk64.sys | `3a48f0e4297947663fbb11702aa1d728` | Detected | This driver has powerful abilities |
| driver7-x86-withoutdbg.sys | `4f191abc652d8f7442ca2636725e1ed6` | Detected | This driver has powerful abilities |
| Dh_Kernel_10.sys | `51207adb8dab983332d6b22c29fe8129` | **Unsuccessful** | This is a regular program, not a driver |
| driver7-x64.sys | `715f8efab1d1c660e4188055c4b28eed` | Detected | This driver has powerful abilities |
| Dh_Kernel.sys | `98763a3dee3cf03de334f00f95fc071a` | **Unsuccessful** | This is a regular program, not a driver |
| d.sys | `a60c9173563b940203cf4ad38ccf2082` | Detected | This driver has powerful abilities |
| dbutil_2_3.sys | `c996d7971c49252c582171d9380360f2` | Detected | This driver has powerful abilities |
| DBUtilDrv2.sys | `d104621c93213942b7b43d65b5d8d33e` | Detected | This driver has powerful abilities |
| dbutil_2_3.sys | `d2fd132ab7bbc6bbb87a84f026fa0244` | **Unsuccessful** | This file looks damaged |
| DBUtilDrv2.sys | `dacb62578b3ea191ea37486d15f4f83c` | Detected | This driver has powerful abilities |

### Batch 38

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| elrawdsk.sys | `1493d342e7a36553c56b2adea150949e` | Detected | This driver has powerful abilities |
| driver7-x86.sys | `1f950cfd5ed8dd9de3de004f5416fe20` | Detected | This driver has powerful abilities |
| fidpcidrv64.sys | `2fed983ec44d1e7cffb0d516407746f2` | Detected | This driver has powerful abilities |
| FairplayKD.sys | `4e90cd77509738d30d3181a4d0880bfa` | Detected | This driver has powerful abilities |
| elrawdsk.sys | `76c643ab29d497317085e5db8c799960` | Detected | This driver has powerful abilities |
| fiddrv64.sys | `bd067efb8cafd971142bc964b4f85df1` | Detected | This driver has powerful abilities |
| EneTechIo64.sys | `d6e9f6c67d9b3d790d592557a7d57c3c` | Detected | This driver has powerful abilities |
| HOSTNT.sys | `e8ebba56ea799e1e62748c59e1a4c586` | Detected | This driver has powerful abilities |

### Batch 39

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| iomem64.sys | `0898af0888d8f7a9544ef56e5e16354e` | Detected | This driver has powerful abilities |
| LenovoDiagnosticsDriver.sys | `121ee36aea275809e6dca642fa069091` | Detected | This driver has powerful abilities |
| kbdcap64.sys | `13bd61916343d94ebefc9a7911d7bf88` | Detected | This driver has powerful abilities |
| iqvw64e.sys | `1898ceda3247213c084f43637ef163b3` | Detected | This driver has powerful abilities |
| kprocesshacker.sys | `1b5c3c458e31bede55145d0644e88d75` | Detected | This driver has powerful abilities |
| HwOs2Ec10x64.sys | `37086ae5244442ba552803984a11d6cb` | Detected | This driver has powerful abilities |
| inpoutx64.sys | `4d487f77be4471900d6ccbc47242cc25` | Detected | This driver has powerful abilities |
| IOMap64.sys | `4da690ba853b12927fafd6b6387828cf` | Detected | This driver has powerful abilities |
| inpoutx64.sys | `5ca1922ed5ee2b533b5f3dd9be20fd9a` | Detected | This driver has powerful abilities |
| HwOs2Ec10x64.sys | `63bfd6567f4c704e8ed6530f5cdd704e` | Detected | This driver has powerful abilities |
| kbdcap64.sys | `91203acddac81511d17a68a030d063a8` | Detected | This driver has powerful abilities |
| inpoutx64.sys | `9321a61a25c7961d9f36852ecaa86f55` | Detected | This driver has powerful abilities |
| IOMap64.sys | `a01c412699b6f21645b2885c2bae4454` | Detected | This driver has powerful abilities |
| LenovoDiagnosticsDriver.sys | `a241964e5a88ce4135988ac18e684f3c` | Detected | This driver has powerful abilities |
| LgDCatcher.sys | `ad6d5177656dfc5b43def5d13d32f9f6` | Detected | This driver has powerful abilities |
| Lv561av.sys | `b47dee29b5e6e1939567a926c7a3e6a4` | Detected | This driver has powerful abilities |
| LenovoDiagnosticsDriver.sys | `b941c8364308990ee4cc6eadf7214e0f` | Detected | This driver has powerful abilities |
| HwOs2Ec7x64.sys | `bae1f127c4ff21d8fe45e2bbfc59c180` | Detected | This driver has powerful abilities |
| kprocesshacker.sys | `bbbc9a6cc488cfb0f6c6934b193891eb` | Detected | This driver has powerful abilities |
| LgDCatcher.sys | `c8c6fadcb7cb85f197ab77e6a7b67aa9` | Detected | This driver has powerful abilities |
| LenovoDiagnosticsDriver.sys | `e0ae49af6741ca8b83b2246cf858f779` | Detected | This driver has powerful abilities |
| LgDCatcher.sys | `ed6348707f177629739df73b97ba1b6e` | Detected | This driver has powerful abilities |
| iomem64.sys | `f1e054333cc40f79cfa78e5fbf3b54c2` | Detected | This driver has powerful abilities |

### Batch 40

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| mhyprot3.sys | `00f887e74faad40e6e97d9d0e9c71370` | Detected | This driver has powerful abilities |
| magdrvamd64.sys | `49938383844ceec33dba794fb751c9a5` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `4b817d0e7714b9d43db43ae4a22a161e` | Detected | This driver has powerful abilities |
| mydrivers.sys | `507a649eb585d8d0447eab0532ef0c73` | Detected | This driver has powerful abilities |
| mhyprot3.sys | `5c9f240e0b83df758993837d18859cbe` | Detected | This driver has powerful abilities |
| mhyprot3.sys | `5cc5c26fc99175997d84fe95c61ab2c2` | Detected | This driver has powerful abilities |
| netfilterdrv.sys | `6133e1008f8c6fc32d4b1a60941bab85` | **Unsuccessful** | No warning signs found |
| Mhyprot2.sys | `67e3b720cee8184c714585a85f8058a0` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `6b2df08bacf640cc2ac6f20c76af07ee` | Detected | This driver has powerful abilities |
| NCHGBIOS2x64.SYS | `6e2178dc5f9e37e6b4b6cbdaef1b12b1` | Detected | This driver has powerful abilities |
| mhyprot3.sys | `766f9ea38918827df59a6aed204d2b09` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `89c7bd12495e29413038224cb61db02e` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `8b779fe1d71839ad361226f66f1b3fe5` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `8f47af49c330c9fcf3451ad2252b9e04` | Detected | This driver has powerful abilities |
| netfilterdrv.sys | `916ba55fc004b85939ee0cc86a5191c5` | Detected | This driver has powerful abilities |
| netfilterdrv.sys | `9258e3cb20e24a93d4afdee9f5a0299c` | **Unsuccessful** | No warning signs found |
| Monitor_win10_x64.sys | `988dabdcf990b134b0ac1e00512c30c4` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `9c8fffef24fc480917236f9a20b80a47` | Detected | This driver has powerful abilities |
| mtcBSv64.sys | `9dfd73dadb2f1c7e9c9d2542981aaa63` | Detected | This driver has powerful abilities |
| ncpl.sys | `a26e600652c33dd054731b4693bf5b01` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `a2c5f994e9b4a74b2f5b51c7a44c4401` | Detected | This driver has powerful abilities |
| msrhook.sys | `c49a1956a6a25ffc25ad97d6762b0989` | Detected | This driver does more than expected |
| Mhyprot2.sys | `d717f8de642b65f029829c34fbd13a45` | Detected | This driver has powerful abilities |
| NCHGBIOS2x64.SYS | `d9ce18960c23f38706ae9c6584d9ac90` | Detected | This driver has powerful abilities |
| Mhyprot2.sys | `dc358c301fb463c2f4e7edb028dfe7e8` | Detected | This driver has powerful abilities |
| netfilterdrv.sys | `e04ff937f6fd273b774f23aed5dd8c13` | Detected | This driver has powerful abilities |
| netfilterdrv.sys | `e65fa439efa9e5ad1d2c9aee40c7238e` | Detected | This driver has powerful abilities |
| mydrivers.sys | `e85f24190d4849eaa331f048de3913e6` | Detected | This driver has powerful abilities |
| NBIOLib_X64.sys, NTIOLib.sys | `f2f728d2f69765f5dfda913d407783d2` | Detected | This driver has powerful abilities |
| mhyprot3.sys | `fa63a634189bd4d6570964e2161426b0` | Detected | This driver has powerful abilities |
| mhyprot3.sys | `fbf729350ca08a7673b115ce9c9eb7e5` | Detected | This driver has powerful abilities |

### Batch 41

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| nvflsh64.sys | `01f092be2a36a5574005e25368426ad2` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `02fc655279b8ea3ef37237c488b675cc` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `05bf59560656c8a9a3191812b0e1235b` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `0e51d96a3b878b396708535f49a6d7cb` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `2e48c3b8042fdcef0ed435562407bd21` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `547971da89a47b6ad6459cd7d7854e12` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `697bbd86ee1d386ae1e99759b1e38919` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `7644bed8b74dc294ac77bf406df8ad77` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `7bdf418a65ec33ec8ff47e7de705a4e1` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `87982977500b93330df08bf372435641` | Detected | This driver has powerful abilities |
| OpenLibSys.sys | `96421b56dbda73e9b965f027a3bda7ba` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `9ade14e58996a6abbfe2409d6cddba6a` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `be54aabf09c3fa4671b6efacafa389e3` | Detected | This driver has powerful abilities |
| NTIOLib_X64.sys, NTIOLib.sys | `c02f70960fa934b8defa16a03d7f6556` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `c60a4bc4fec820d88113afb1da6e4db3` | Detected | This driver has powerful abilities |
| OpenLibSys.sys | `ccf523b951afaa0147f22e2a7aae4976` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `d3e40644a91327da2b1a7241606fe559` | Detected | This driver has powerful abilities |
| nvflsh64.sys | `db2fc89098ac722dabe3c37ed23de340` | Detected | This driver has powerful abilities |

### Batch 42

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| PanMonFltX64.sys | `0067c788e1cb174f008c325ebde56c22` | **Unsuccessful** | No warning signs found |
| PanIOx64.sys | `0d6fef14f8e1ce5753424bd22c46b1ce` | Detected | This driver has powerful abilities |
| PanMonFlt.sys | `2850608430dd089f24386f3336c84729` | Detected | This driver has powerful abilities |
| phymem64.sys | `2c54859a67306e20bfdc8887b537de72` | Detected | This driver has powerful abilities |
| ProtectS.sys | `3db2afc15e7cc78bd11f4c726060db5c` | **Unsuccessful** | This file looks damaged |
| phymem64.sys | `50493aa68b56d96cf2493f7f18006933` | Detected | This driver has powerful abilities |
| phymem64.sys | `57a1995aa572caee922a8ea19ccd7802` | Detected | This driver has powerful abilities |
| Phymemx64.sys | `715572dfe6fb10b16f980bfa242f3fa5` | Detected | This driver has powerful abilities |
| ProtectS.sys | `986f083e5fd01eea4ec3b2575a110a95` | **Unsuccessful** | This file looks damaged |
| PanIO.sys | `9a9dbf5107848c254381be67a4c1b1dd` | Detected | This driver has powerful abilities |
| physmem.sys | `a0e2223868b6133c5712ba5ed20c3e8a` | Detected | This driver has powerful abilities |
| otipcibus.sys | `d5a642329cce4df94b8dc1ba9660ae34` | Detected | This driver has powerful abilities |
| Phymemx64.sys | `e7ab83a655b0cd934a19d94ac81e4eec` | Detected | This driver has powerful abilities |
| PhlashNT.sys | `e9e786bdba458b8b4f9e93d034f73d00` | Detected | This driver has powerful abilities |
| piddrv64.sys | `fd7de498a72b2daf89f321d23948c3c4` | Detected | This driver has powerful abilities |

### Batch 43

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| smep_namco.sys | `02198692732722681f246c1b33f7a9d9` | Detected | This driver has powerful abilities |
| rzpnk.sys | `05a6f843c43d75fbce8e885bb8656aa4` | Detected | This driver has powerful abilities |
| semav6msr.sys | `07f83829e7429e60298440cd1e601a6a` | Detected | This driver has powerful abilities |
| Se64a.sys | `0a6a1c9a7f80a2a5dcced5c4c0473765` | Detected | This driver has powerful abilities |
| rzpnk.sys | `0d8daf471d871deb90225d2953c0eb95` | Detected | This driver has powerful abilities |
| rzpnk.sys | `1c9d2a993e99054050b596d88b307d95` | Detected | This driver has powerful abilities |
| rzpnk.sys | `2229d5a9a92b62df4df9cf51f48436f7` | Detected | This driver has powerful abilities |
| rzpnk.sys | `288471f132c7249f598032d03575f083` | Detected | This driver has powerful abilities |
| superbmc.sys | `2927eac51c46944ab69ba81462fb9045` | Detected | This driver has powerful abilities |
| rzpnk.sys | `2e7d824a49d731da9fc96262a29c85ce` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `31a331a88c6280555859455518a95c35` | Detected | This driver has powerful abilities |
| superbmc.sys | `3473faea65fba5d4fbe54c0898a3c044` | Detected | This driver has powerful abilities |
| rtkio.sys | `34edf3464c3f5605c1ca3a071f12e28c` | Detected | This driver has powerful abilities |
| rzpnk.sys | `36527fdb70ed6f74b70a98129f82ad62` | Detected | This driver has powerful abilities |
| rzpnk.sys | `3c1f92a1386fa6cf1ba51bae5e9a98dd` | Detected | This driver has powerful abilities |
| rzpnk.sys | `3fda3d414c31ad73efd8ccceeaa3bdc2` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `4ae55080ec8aed49343e40d08370195c` | Detected | This driver has powerful abilities |
| rzpnk.sys | `4cc3ddd5ae268d9a154a426af2c23ef9` | Detected | This driver has powerful abilities |
| rtkio.sys | `4e67277648c63b79563360dac22b5492` | Detected | This driver has powerful abilities |
| rzpnk.sys | `4e92f1c677e08fd09b57032c5b47ca46` | Detected | This driver has powerful abilities |
| SysInfo.sys | `5228b7a738dc90a06ae4f4a7412cb1e9` | Detected | This driver has powerful abilities |
| rzpnk.sys | `560069dc51d3cc7f9cf1f4e940f93cae` | Detected | This driver has powerful abilities |
| speedfan.sys | `5f9785e7535f8f602cb294a54962c9e7` | Detected | This driver has powerful abilities |
| rtkio.sys | `664ad9cf500916c94fc2c0020660ac4e` | Detected | This driver has powerful abilities |
| rzpnk.sys | `6846c2035b4c56b488d2ce2c69a57261` | Detected | This driver has powerful abilities |
| rtkio.sys | `70dcd07d38017b43f710061f37cb4a91` | Detected | This driver has powerful abilities |
| rtkio.sys | `7aa34cd9ea5649c24a814e292b270b6f` | Detected | This driver has powerful abilities |
| semav6msr.sys | `7d84a4ed0fcca3d098881a3f3283724b` | Detected | This driver has powerful abilities |
| rtkio.sys | `7dd538bcaa98d6c063ead8606066333f` | Detected | This driver has powerful abilities |
| superbmc.sys | `7e3a6f880486a4782b896e6dbd9cc26f` | Detected | This driver has powerful abilities |
| superbmc.sys | `7f258c0161e9edca8e7f85ac0dd68e46` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `875c44411674b75feb07592aeffa09c1` | Detected | This driver has powerful abilities |
| rzpnk.sys | `8de7dcade65a1f51605a076c1d2b3456` | Detected | This driver has powerful abilities |
| rzpnk.sys | `935a7df222f19ac532e831e6bf9e8e45` | Detected | This driver has powerful abilities |
| rtkio.sys | `96a8b535b5e14b582ca5679a3e2a5946` | Detected | This driver has powerful abilities |
| rtkio.sys | `96e10a2904fff9491762a4fb549ad580` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `9cbdb5fb6dc63cb13f10b6333407cbb9` | Detected | This driver has powerful abilities |
| superbmc.sys | `a7d3ebfb3843ee28d9ca18b496bd0eb2` | Detected | This driver has powerful abilities |
| superbmc.sys | `aad4fb47cb39a9ab4159662a29e1ee88` | Detected | This driver has powerful abilities |
| rzpnk.sys | `b4598c05d5440250633e25933fff42b0` | Detected | This driver has powerful abilities |
| rtkio.sys | `b5ada7fd226d20ec6634fc24768f9e22` | Detected | This driver has powerful abilities |
| rtkio.sys | `b8b6686324f7aa77f570bc019ec214e6` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `bdc3b6b83dde7111d5d6b9a2aadf233f` | Detected | This driver has powerful abilities |
| rzpnk.sys | `d4a299c595d35264b5cfd12490a138dc` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `dad8f40626ed4702e0e8502562d93d7c` | Detected | This driver has powerful abilities |
| rtkio.sys | `daf800da15b33bf1a84ee7afc59f0656` | Detected | This driver has powerful abilities |
| rtkio.sys | `dd050e79c515e4a6d1ae36cac5545025` | Detected | This driver has powerful abilities |
| segwindrvx64.sys | `f14359ceb3705d77353b244bb795b552` | Detected | This driver has powerful abilities |
| rtkio.sys | `f23b2adcfab58e33872e5c2d0041ad88` | Detected | This driver has powerful abilities |
| smep_capcom.sys | `f406c5536bcf9bacbeb7ce8a3c383bfa` | Detected | This driver has powerful abilities |
| rzpnk.sys | `f5e6ef0dcbb3d4a608e9e0bba4d80d0a` | Detected | This driver has powerful abilities |
| rzpnk.sys | `f758e7d53184faab5bc51f751937fa36` | Detected | This driver has powerful abilities |
| rzpnk.sys | `f8a13d4413a93dd005fad116cbd6b6f7` | Detected | This driver has powerful abilities |
| rzpnk.sys | `fef60a37301e1f5a3020fa3487fb2cd7` | Detected | This driver has powerful abilities |
| rtkio.sys | `ffd0c87d9bf894af26823fbde94c71b6` | Detected | This driver has powerful abilities |

### Batch 44

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| viraglt64.sys | `43830326cd5fae66f5508e27cbec39a0` | Detected | This driver has powerful abilities |
| UCOREW64.SYS | `a17c58c0582ee560c72f60764ed63224` | Detected | This driver has powerful abilities |
| viragt.sys | `ab7b28b532beba6a6c0217bc406b80ee` | Detected | This driver has powerful abilities |
| VProEventMonitor.sys | `cd9f0fcecf1664facb3671c0130dc8bb` | Detected | This driver has powerful abilities |
| viragt.sys | `e79c91c27df3eaf82fb7bd1280172517` | Detected | This driver has powerful abilities |

### Batch 45

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| WINIODrv.sys | `0761c357aed5f591142edaefdf0c89c8` | Detected | This driver has powerful abilities |
| WinRing0.sys | `0c0195c48b6b8582fa6f6373032118da` | Detected | This driver has powerful abilities |
| WinRing0.sys | `12cecc3c14160f32b21279c1a36b8338` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `1762105b28eb90d19e9ab3acde16ead6` | Detected | This driver has powerful abilities |
| WinRing0.sys | `1c57d067b9fc5e9ef9aeb14223481243` | Detected | This driver has powerful abilities |
| WinRing0.sys | `27bcbeec8a466178a6057b64bef66512` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `33b3842172f21ba22982bfb6bffbda27` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `356bda2bf0f6899a2c08b2da3ec69f13` | Detected | This driver has powerful abilities |
| WinRing0.sys | `3eb13af71e265728e7cb06c4e958c3f8` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `4cee9945f9a3e8f2433f5aa8c58671fb` | Detected | This driver does more than expected |
| WinRing0.sys | `6174b6fcd8815c6c6945ac972be924a4` | Detected | This driver has powerful abilities |
| WinRing0.sys | `828bb9cb1dd449cd65a29b18ec46055f` | Detected | This driver has powerful abilities |
| WinRing0.sys | `845af1ba23c8d5e64def61bcc441604c` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `9e0af1fe4d6dd2ca4721810ed1c930d6` | Detected | This driver has powerful abilities |
| WINIODrv.sys | `a86150f2e29b35369afa2cafd7aa9764` | Detected | This driver has powerful abilities |
| WINIODrv.sys | `ad22a7b010de6f9c6f39c350a471a440` | Detected | This driver has powerful abilities |
| WinRing0.sys | `b94c5984c8328ef8c8a5533ee10b59e2` | Detected | This driver has powerful abilities |
| WinRing0.sys | `bc273c0f3c14e19822114cd2bc5b6a97` | Detected | This driver has powerful abilities |
| WiseUnlo.sys | `da8437200af5f3f790e301b9958993d2` | Detected | This driver does more than expected |
| WiseUnlo.sys | `e626956c883c7ff3aeb0414570135a58` | Detected | This driver does more than expected |

### Batch 46

| Driver | Sample (MD5) | Outcome | DriverGate result |
|---|---|---|---|
| zam64.sys | `06897b431c07886454e0681723dd53e6` | Detected | This driver has powerful abilities |
| zam64.sys | `21e13f2cb269defeae5e1d09887d47bb` | Detected | This driver has powerful abilities |
| zam64.sys | `2a3ce41bb2a7894d939fbd1b20dae5a0` | Detected | This driver has powerful abilities |
| zam64.sys | `5054083cf29649a76c94658ba7ff5bce` | Detected | This driver has powerful abilities |
| zam64.sys | `51e7b58f6e9b776568ffbd4dd9972a60` | Detected | This driver has powerful abilities |
| zam64.sys | `707ab1170389eba44ffd4cfad01b5969` | Detected | This driver has powerful abilities |
| zam64.sys | `75e50ae2e0f783e0caf912f45e15248a` | Detected | This driver has powerful abilities |
| zam64.sys | `99c131567c10c25589e741e69a8f8aa3` | Detected | This driver has powerful abilities |
| zam64.sys | `9e0659d443a2b9d1afc75a160f500605` | Detected | This driver has powerful abilities |
| zam64.sys | `a87587ee2f2281297f24bbd96902faa5` | Detected | This driver has powerful abilities |
| zam64.sys | `d4a10447fdaff7a001715191c1f914b6` | Detected | This driver has powerful abilities |
| zam64.sys | `db46c56849bbce9a55a03283efc8c280` | Detected | This driver has powerful abilities |
| zam64.sys | `e5f8fcdfb52155ed4dffd8a205b3d091` | Detected | This driver has powerful abilities |
