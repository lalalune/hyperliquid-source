# RE-015 #3921: complete /info reply bytes of node #115 from the reply selector

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `ade3ebccfe`; extended on `9ec5f3d02e` (perpDexLimits, then validatorL1Votes) and on `3e9acc25d9` (eight scalar, vector and set arms, then the reserve and two annotation arms). No reference source for the node code.
- The `outcomeTemplates` extension uses `08bd5da5dd3d3affc8a5327d39ba2d09901c1b4d` as its base.
- The `spotDeployState` extension uses `393a0a1a4f5561b5e3948d6cac216c2ea6042150` as its base.
- The `aqav2InterestHistory` extension uses `d5bfe764d8516b3f1d3116b692d0e7b50c0a3029` as its base.
- The `gossipPriorityAuctionStatus` extension uses `70dd2ba631accd778939fc54ad7ac24730291a67` as its base.
- The `settledOutcome` and `settledQuestion` extension uses `d3ea846cbeeffb2df87e6ac8d4ef5f9465ac28de` as its base.
- The `borrowLendUserState` and `allBorrowLendReserveStates` extension uses `d94b92e9174b92c7e3ea711156809ea5e48cef6c` as its base.
- The `openOrders` and `frontendOpenOrders` extension uses `5dd05729a9e4951566fdc9cc300ab252e5f6b417` as its base.
- The `exchangeStatus` and `perpDexs` extension uses `8f33706892fae5ac857ef2e940b6c8e40304b84a` as its base.
- The `outcomeMeta`, `userStarState`, `leadingVaults` and `extraAgents` extension uses `b46ee89f9b3721e3a8367bbc5e477b2ced093480` as its base.
- The `meta`, `allPerpMetas`, `spotMeta`, `perpConciseAnnotations` and `tokenConciseAnnotations` extension uses `894bac0ac4e597c3db623e52230d71c2e98ede13` as its base.
- The `clearinghouseState`, `spotClearinghouseState`, `activeAssetData`, `vaultSummaries`, `subAccounts`, `subAccounts2` and `userFees` extension uses `0c92fbccbc3249b3ec854ad328a8f7c95b223d0a` as its base.
- The `webData2` and `webData3` extension uses `d4e3d21dbb00c2d0a2b336334554e5c5c5a98b4a` as its base.
- Claim status: observation for the interpreted replies and the instruction facts cited below;
  inference for reply names (from the selector packet's jump-table order); unresolved items listed
  at the end.
- Scope included: the selector `0x2f00c30` for all 55 arms, the template collector
  `0x2ee5920` and the Rust writers for 293 replies.
- Scope excluded: the request handler and the state
  queries that build a reply, every progress gate. No byte window is registered.

## Why

The behavior emulation packet (`RE-015-node115-info-api-behavior-emulation`) runs 11 reply
serializers, but serves each field writer (`0x2ebfd30`, `0x2ebf720`, `0x2ec0710`, ...) with a
Python model, so f64 text, string escaping, integer width and the outer constructor are modelled
rather than taken from #115. The issue's behavior section asks for complete response bytes.

## Reproduce

From the repository root, Python 3 and the 1.95.0 toolchain:

```sh
packet=research/work-items/RE-015-i3921-info-reply-bytes-115
python3 "$packet/verify.py" --check       # re-interprets #115, compares replies.tsv, runs 142 controls
(cd "$packet" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test reply_bytes_115 --test extended_variants_and_router --test handler_and_variants --test outcome_fees --test behavior_emulation_115 --test perp_annotation_115 --test token_annotation_115 --test token_concise_annotations_115 --test active_asset_data_115 --test asset_positions_115 --test clearinghouse_positions --test spot_state --test sub_accounts_115 --test user_fees_115 --test vault_summaries
```

`verify.py` reads the pinned ELF through `tools/x86_115.py` (SHA-256 checked; the binary is
read as data, never executed). Output of the runs is in `offline.log`.

## Evidence

The selector `0x2f00c30` reads the discriminant at +0 and subtracts two at `0x2f00c42`
to index its jump table. Arm 21 uses a separate rule for values below two. Arm 52 reads
the payload from +8. The interpreter follows the #115 instructions through the arm,
the reply constructor, the type's `Serialize`, serde_json's map and sequence code,
the string escaper `0x2ecabd0`, the f64 text helper `0x44a61d0` with `core::fmt`'s float
formatter, the `HeaderMap` insert and `Bytes::from`. Python serves only jemalloc `malloc`,
`realloc`, `sdallocx` (slots `0x64df480`, `0x64df588`, `0x64df4a0`) and libc `memcpy`,
`memmove`, `memset`. `mallocx`, `rallocx` and the allocation error handler are refused.

Checks made on every run:

- each arm's first call is the constructor listed below (decoded from the jump table `0x642598`);
- the selector returns the out pointer, the header map has one entry whose value is the 16 bytes
  `application/json` and whose key is the standard header with index 29, and the status at
  out+0x88 is 200;
- every heap block of the payload is freed with its exact size, and the only live blocks after the
  reply are the body buffer, its 24-byte `Bytes` shared header (buffer, capacity, refcount 1),
  and the header map's indices and entries. A wrong payload layout fails this check, so the
  layouts below are tied to the node's own drop code.

| index | reply (inferred name) | constructor | payload layout used |
| ---: | --- | --- | --- |
| 1 | webData2 | `0x2efce50` | Box of `0x248` B: `agentValidUntil` Option<u64> +0x000, `spotState` (arm 9 layout, `0xa8` B) +0x010, `clearinghouseState` (arm 8 layout, `0x70` B) +0x0b8, `leadingVaults` Vec +0x128, `openOrders` Vec of `0xa8`-B rows (arm 12 row) +0x140, `meta` `0x40` B +0x158, `assetCtxs` Vec of `0x78`-B rows +0x198, `spotAssetCtxs` Vec of `0x58`-B rows +0x1b0, `twapStates` L1Map<u64, TwapState> +0x1c8 (tree leaf `0x590` B or ring stride `0x80`), `totalVaultEquity` +0x1e8, `cumLedger` +0x1f0, `serverTime` +0x1f8, `perpsAtOpenInterestCap` BTreeSet<String> +0x200, `user` +0x218, `agentAddress` Option<[u8; 20]> +0x22c, `isVault` +0x241, `optOutOfSpotDusting` +0x242 (writer `0x2f13180`, drop `0x2f03390`) |
| 2 | webData3 | `0x2ef58e0` | `0x68` B inline: `userState` `0x50` B +0x00 (`agentValidUntil` +0x00, `cumLedger` +0x10, `serverTime` +0x18, `user` +0x20, `agentAddress` +0x34, `isVault` +0x49, `optOutOfSpotDusting` +0x4a, `dexAbstractionEnabled` Option<bool> +0x4b, `abstraction` u8 +0x4c), `perpDexStates` Vec of `0x38`-B rows +0x50 (`leadingVaults` +0x00, `totalVaultEquity` +0x18, `perpsAtOpenInterestCap` +0x20) (writer `0x2f134b0`, drop `0x2f02990`) |
| 6 | outcomeMeta | `0x2efecb0` | `Arc<OutcomeMeta>` (`ArcInner` `0x60` B: `strong=1` +0, `weak=1` +8, `OutcomeMeta` `0x50` B at +0x10: `outcomes` Vec of `0xa0`-B rows +0x00, `questions` Vec of `0x70`-B rows +0x18, `deployers` Vec of `0x50`-B rows +0x30, `f64` `feeScale` +0x48 skipped iff bits == `+0.0`; writer `0x2f16a00`, `Arc::drop_slow` `0x2ee4040` via GOT `0x64e5f88`) |
| 7 | outcomeDeployerLimits | `0x2efd690` | u64, u64 |
| 8 | clearinghouseState | `0x2efa180` | `0x70` B: `assetPositions` Vec of `0x90`-B `AssetPosition` rows +0x00 (`entryPx` Option<f64> +0x00, `liquidationPx` Option<f64> +0x10, `coin` String +0x20, `leverage` 16 B +0x38, `szi`/`positionValue`/`unrealizedPnl`/`returnOnEquity`/`marginUsed` 5 f64 +0x48, `cumFunding` 3 f64 +0x70, `maxLeverage` u8 +0x88; writer `0x2ec8ab0` -> `0x2f06b30` emits every row verbatim including `szi == 0.0`), `marginSummary` 4 f64 +0x18, `crossMarginSummary` 4 f64 +0x38, `crossMaintenanceMarginUsed` f64 +0x58, `withdrawable` f64 +0x60, `time` u64 +0x68 (writer `0x2f13fb0`, drop `0x2f038b0`) |
| 9 | spotClearinghouseState | `0x2efe550` | `0xa8` B: `portfolioMarginRatio` Option<f64> +0x00 (skip None), `balances` Vec of `0x80`-B rows +0x10 (`token` Option<u64> +0x00, `spotHold`/`ltv`/`borrowed`/`supplied` 4 Option<f64> +0x10..+0x50, `coin` String +0x50, `total`/`hold`/`entryNtl` 3 f64 +0x68; writer `0x2f0e8c0`), `evmEscrows` Vec of `0x28`-B rows +0x28 (skip empty; `coin` +0x00, `token` u64 +0x18, `total` f64 +0x20; writer `0x2f0e770`), three `Option<L1Map<u64, f64>>` at +0x40/+0x60/+0x80 (absent niche `(1<<63)+1`; BTreeMap leaf `0xc0` B / internal `0x120` B or VecDeque stride `16` B; writer `0x2ec72d0` -> `0x2eac9e0`), `portfolioMarginEnabled` bool +0xa0 (skip false; writer `0x2f0eb30`, drop `0x2f03f70` -> `0x2f0d7c0`) |
| 13 | activeAssetData | `0x2eff4f0` | `0x68` B: `coin` String +0x00, `leverage` 16 B +0x18 (`u8` 0=cross/1=isolated, `u32` value +4, `f64` rawUsd +8; writer `0x2f061b0`), `maxTradeSzs` `[f64; 2]` +0x28, `availableToTrade` `[f64; 2]` +0x38, `markPx` f64 +0x48, `user` `[u8; 20]` +0x50 (writer `0x2f13e00`, inline `coin` drop `0x2f01224`) |
| 15 | vaultSummaries | `0x2ef7330` | Vec of `0x78`-B `VaultSummary` rows: `relationship` tag u64 +0x00 (`0=normal`, `1=child`, `2=parent`) + `BTreeSet<[u8; 20]>` +0x08 (parent only), `name` String +0x20, `tvl` f64 +0x38, `createTimeMillis` u64 +0x40, `vaultAddress` `[u8; 20]` +0x48, `leader` `[u8; 20]` +0x5c, `isClosed` bool +0x70 (vec writer `0x2eb9880` -> `0x2ed7b10`, drop `0x2f03ca0` -> `0x2f0c9d0`) |
| 16 | userVaultEquities | `0x2ef8d60` | Vec of 40-B rows: f64 +0, u64 +8, [u8;20] +0x10 (row writer `0x2ed8510`) |
| 17 | leadingVaults | `0x2efa530` | Vec of `0x30`-B rows: `name` String +0x00, `address` [u8;20] +0x18; emits `"address"`, `"name"` (vec writer `0x2eb4cf0`, row writer `0x2ed8b10`, drop `0x2f02ac0`) |
| 18 | extraAgents | `0x2efb080` | Vec of `0x40`-B rows: `validUntil` Option<u64> +0x00 (tag u64 +0, val u64 +8), `name` String +0x10, `address` [u8;20] +0x28; emits `"name"`, `"address"`, `"validUntil"` (vec writer `0x2eb9ac0`, row writer `0x2ed7770`, drop `0x2f03930`) |
| 19 | subAccounts | `0x2ef6040` | `Option<Vec<SubAccount>>` (None = `i64::MIN` in cap word -> `null`): `0x158`-B rows nesting `spotState` `0xa8` B +0x00, `name` String +0xa8, `clearinghouseState` `0x70` B +0xc0, `subAccountUser` `[u8; 20]` +0x130, `master` `[u8; 20]` +0x144 (vec writer `0x2eb4bb0` -> `0x2f135d0`, drop `0x2f02540` -> `0x2eeaa80` -> `0x2ee9c30`) |
| 20 | subAccounts2 | `0x2efac90` | `Option<Vec<SubAccount2>>` (None = `i64::MIN` in cap word -> `null`): `0x110`-B rows nesting `spotState` `0xa8` B +0x00, `name` String +0xa8, `dexToClearinghouseState` `L1Map<String, ClearinghouseState>` +0xc0 (BTreeMap leaf `0x5e8` B / internal `0x648` B: 11 `0x70`-B values +0x00, parent +0x4d0, 11 String keys +0x4d8, `parent_idx` +0x5e0, `len` +0x5e2, edges +0x5e8; or VecDeque stride `0x88` B: String +0x00, CH +0x18; writer `0x2ec1920` -> `0x2eaefc0`), `subAccountUser` +0xe0, `master` +0xf4, `abstraction` u8 +0x108 (`0` omitted, `1..=4` via `0x2ede720`; writer `0x2eb17e0` -> `0x2f13750`, drop `0x2f025a0` -> `0x2f0e030` / `0x2ee1800`) |
| 21 | userFees | `0x2ef9110` | `0x120` B starting at **reply +0** (first word `trial` tag `0`/`1` < 2 keeps arm 21 via `cmovae` at `0x2f00c4b`): `trial` Option<(4 f64, u64)> +0x00, `nextTrialAvailableTimestamp` Option<u64> +0x30, `dailyUserVlm` Vec<0x20 B> +0x40 (3 f64 + `NaiveDate` `0x1628bc0`), `vip` Vec<0x28 B> +0x58, `mm` Vec<0x10 B> +0x70, `stakingDiscountTiers` Vec<0x10 B> +0x88, `schedule` 5 f64 +0xa0, `user` 6 f64 +0xc8, `activeStakingDiscount` 2 f64 +0xf8, `stakingLink` u8 tag + `[u8; 20]` +0x108 (`3` = `null`; writer `0x2ed6f70`, drop `0x2f02a40`) |
| 22 | userRateLimit | `0x2efe1a0` | f64, u64, u64, u64 |
| 26 | votes | `0x2efcaa0` | Vec of 48-B rows: [u8;32] id +0, u64 amount +0x20, u8 choice +0x28 (row writer `0x2ed83c0`) |
| 23 | spotDeployState | `0x2ef89b0` | Optional auction at +0, vector of 216-byte state rows at +56 |
| 24, 25 | spotPair/perpDeployAuctionStatus | `0x2effc50` | Option: tag 2 at +0 (u32 compare at `0x2effc9c`) is None |
| 27 | delegations | `0x2efbf90` | Vec of 40-B rows, same shape (row writer `0x2ed8120`) |
| 28 | delegatorSummary | `0x2ef4290` | f64, f64, f64, u64 |
| 29 | maxBuilderFee | `0x2f00030` | u64 |
| 30 | userToMultiSigSigners | `0x2ef76e0` | Option tag u64 +0 (0 None); BTreeSet<[u8;20]> {root, height, length} +8; threshold u64 +0x20 (writer `0x2f19210`) |
| 34 | marginTable | `0x2efb720` | String +0, Vec<tier> +0x18; tier 16 B: f64 +0, u8 +8 |
| 38 | perpDexStatus | `0x2efc6f0` | f64 |
| 33 | validatorL1Votes | `0x2ef9dd0` (-> `0x2eb6900`) | Vec of 0xe0-B rows: voters Option tag u64 +0, BTreeSet<[u8;20]> +8; action +0x20 (below); expireTime u64 +0xd0; quorumReached u8 +0xd8 (row writer `0x2ed6430`) |
| 0 | fileSnapshot | `0x2efb430` | unit; the constructor stores `null` (`movl $0x6c6c756e` at `0x2efb454`) |
| 3 | meta | `0x2efda40` | `0x40` B: `universe` Vec of `0x40`-B `PerpMetaEntry` rows +0x00 (`deployerFeeScale` Option<f64> +0x00, `name` String +0x10, `marginTableId` u32 +0x28, `lastFeeScaleChangeTime` Option<NaiveDateTime> +0x2c niche 0, `onlyIsolated` +0x38, `isDelisted` +0x39, `marginMode` u8 +0x3a skip 0, `growthMode` u8 +0x3b skip 1, `maxLeverage` u8 +0x3c, `szDecimals` u8 +0x3d), `marginTables` `L1Map<u32, MarginTable>` +0x18 (omitted when len==0; BTreeMap leaf `0x248` B / internal `0x2a8` B or VecDeque stride `0x38`), `collateralToken` u64 +0x38 (writer `0x2f18910` -> `0x2f186b0` / `0x2eb8dd0`, drop `0x2f02b70` -> `0x2f0d370` / `0x2ee1bb0`) |
| 4 | allPerpMetas | `0x2efa8e0` | Vec of `0x40`-B `PerpMeta` elements (identical to arm 3; vec writer `0x2eb99a0` -> `0x2f18910`, drop `0x2f03b00` -> `0x2ee7e50`) |
| 5 | spotMeta | `0x2ef5c90` | `0x30` B: `universe` Vec of `0x38`-B `SpotMarket` rows +0x00 (`name` +0x00, `tokens` `[u64; 2]` +0x18, `index` u64 +0x28, `isCanonical` +0x30), `tokens` Vec of `0xa8`-B `SpotToken` rows +0x18 (`name` +0x00, `fullName` Option<String> +0x18 null, `deployerLabel` Option<String> +0x30 skip, `index` u64 +0x48, `tokenId` `[u8; 16]` +0x50, `deployerTradingFeeShare` f64 +0x60, `debugDetails` Option<SpotTokenDebugDetails> +0x68 niche byte `2` at +0x74 skip, `evmContract` Option<EvmContract> +0x8c tag 0 null / tag 1 + `[u8; 20]` + `i8`, `isCanonical` +0xa2, `szDecimals` +0xa3, `weiDecimals` +0xa4; writer `0x2f190f0`, drop `0x2f02c50`) |
| 10 | openOrders | `0x2efe900` | Vec of `0x58`-B rows: coin String +0, f64 limitPx +0x18, f64 sz +0x20, u64 oid +0x28, u64 timestamp +0x30, f64 origSz +0x38, u8 side +0x40 (0 `B`, 1 `A`), bool reduceOnly +0x41 (omitted when false), Option<[u8;16]> cloid +0x42..+0x53 (omitted when None) (vec writer `0x2eaeea0`, row writer `0x2f143b0`, drop `0x2f039b0`) |
| 11 | exchangeStatus | `0x2eff8a0` | `0x20` B: specialStatuses Option<Vec<String>> +0x00 (niche `i64::MIN` at +0 = `null`, else `0x2eca910`), u64 time +0x18 (writer `0x2f06da0`, drop `0x2f03140`) |
| 12 | frontendOpenOrders | `0x2efc340` | Vec of `0xa8`-B rows: coin +0x00, triggerCondition +0x18, recursive children Vec<Self> +0x30, orderType +0x48, f64 limitPx/sz +0x60/+0x68, u64 oid/timestamp +0x70/+0x78, f64 triggerPx/origSz +0x80/+0x88, u8 side +0x90, bools isTrigger/isPositionTpsl/reduceOnly +0x91..+0x93, Option<[u8;16]> cloid +0x94..+0xa5 (null when None), Option<Tif> tif +0xa5 (0..=4 or 5=null) (vec writer `0x2ead460`, row writer `0x2f15790`, drop `0x2f02e20` -> `0x2eea880` -> `0x2ee7a10`) |
| 14 | maxMarketOrderNtls | `0x2ef6820` | Vec of 16-B rows: u8 +0 (`movzbl` at `0x2eb1981`), f64 +8 (`0x2edf980`) (row writer `0x2eb1920`) |
| 31 | userRole | `0x2efddf0` | tag byte +0 (writer `0x2ee27b0`, table `0x64230c`), address +1 for tags 2 and 4 |
| 32 | perpsAtOpenInterestCap | `0x2ef4640` | BTreeSet<String> {root, height, length}: leaf 0x118 B (keys from +8, parent_idx +0x110, len +0x112), internal 0x178 B |
| 37 | userDexAbstraction | `0x2ef7ac0` | Option<bool> byte, passed in `%sil`: 0 false, 1 true, 2 None |
| 42 | userAbstraction | `0x2ef6bd0` | tag byte (writer `0x2ede720`) |
| 44 | perpCategories | `0x2ef9940` | i64::MIN then BTreeMap<String, String> (leaf 0x220 B: keys from +8, values from +0x110, parent_idx +0x218, len +0x21a; internal 0x280 B), else VecDeque<(String, String)> {cap, ptr, head, len} of 48-B rows |
| 39 | borrowLendUserState | `0x2ef5180` | `0x38` B: healthFactor Option<f64> +0x00, tokenToState L1Map<u64, BorrowLendTokenState> +0x10 (BTreeMap leaf 0x278 B / internal 0x2d8 B or VecDeque stride 0x38; BorrowLendTokenState 0x30 B = Option<BorrowLendAmount> borrow +0x00, supply +0x18), health Option<BorrowLendHealth> byte +0x30 (0..=3, 4 = null) (writer `0x2f0fd90`, drop `0x2f02b40` -> `0x2f0e190`) |
| 40 | borrowLendReserveState | `0x2ef85d0` | Option (None = 2 in the first word); Option<f64> {tag, value} utilization +0x00, oraclePx +0x10, totalSupplied +0x20, totalBorrowed +0x30; f64 borrowYearlyRate +0x40, supplyYearlyRate +0x48, balance +0x50, ltv +0x58 |
| 41 | allBorrowLendReserveStates | `0x2ef94c0` | L1Map<u64, Option<BorrowLendReserveState>> (32 B): i64::MIN then BTreeMap (leaf 0x488 B / internal 0x4e8 B: values +0x00 stride 0x60, parent +0x420, u64 keys +0x428, parent_idx +0x480, len +0x482, edges +0x488), else VecDeque stride 0x68 (u64 key +0x00, Option<Reserve> +0x08 with tag 2 = null) (writer `0x2eb1f00`, drop `0x2f02740` -> `0x2f0d460`) |
| 43, 46 | perp/tokenAnnotation | `0x2ef81e0` | Option (None = i64::MIN at +0, `0x2ef822e`); category String +0, description +0x18, keywords Vec<String> +0x30, displayName Option<String> +0x48 (writer `0x2f052a0`) |
| 45 | perpConciseAnnotations | `0x2efd200` | `L1Map<String, ConciseAnnotation>` (32 B): `i64::MIN` then BTreeMap (leaf `0x430` B / internal `0x490` B: parent +0, String keys +0x08, `0x48`-B values +0x110, parent_idx +0x428, len +0x42a, edges +0x430), else VecDeque stride `0x60` (String +0x00, `ConciseAnnotation` +0x18: `category` +0x00, `keywords` Vec<String> +0x18 skip empty, `displayName` Option<String> +0x30 skip None; writer `0x2eb9be0` -> `0x2f05440`, drop `0x2f032b0` -> `0x2f0df30` / `0x2ee1cc0`) |
| 47 | tokenConciseAnnotations | `0x2eff060` | `L1Map<u64, ConciseAnnotation>` (32 B): `i64::MIN` then BTreeMap (leaf `0x380` B / internal `0x3e0` B: parent +0, `u64` keys +0x08, `0x48`-B values +0x60, parent_idx +0x378, len +0x37a, edges +0x380), else VecDeque stride `0x50` (`u64` +0x00, `ConciseAnnotation` +0x08; writer `0x2eb8340` -> `0x2ee1ee0` / `0x2f05440`, drop `0x2f03320` -> `0x2f0de70` / `0x2ee1b00`) |
| 48 | settledOutcome | `0x2ef4da0` | Option (None = tag 3 at +0, `0x2ef4dec`, 0x100 B): question Option<SettledOutcomeQuestionRef> +0x00 (tag 2 None = omitted; tag 0 `active` / tag 1 `settled` u64 +0x08, name +0x10, description +0x28; writer `0x2f16fa0` -> `0x2f162c0`), spec OutcomeSpec +0x40 (writer `0x2f16d90`: u64 outcome +0x90, `[SideSpec; 2]` +0x30 via `0x2f01c60` -> `0x2f16640`, Option<String> venue +0x78, f64 deployerFeeScale +0x98), details String +0xe0, f64 settleFraction +0xf8 (writer `0x2f16720`, drop `0x2f02240`) |
| 49 | settledQuestion | `0x2ef7df0` | Option (None = i64::MIN at +0, `0x2ef7e3e`, 0x58 B): name String +0x00, description String +0x18, u64 question +0x30, u64 fallbackOutcome +0x38, BTreeSet<u64> namedOutcomes +0x40 (leaf 0x68 B, internal 0xc8 B; writer `0x2f16880` -> `0x2ec5f70`, drop `0x2f02350` -> `0x2f0cfc0`) |
| 50 | approvedBuilders | `0x2ef6f80` | Vec<[u8; 20]> (writer `0x2eb1d90`) |
| 51 | gossipPriorityAuctionStatus | `0x2f003b0` | Option (None = i64::MIN at +0, `0x2f00404`): `(Vec<Option<Ipv4Addr>>, Vec<DeployAuctionStatus>)` (5-B slots `0x2eac810`, 56-B auctions `0x2eba7a0`) |
| 52 | outcomeTemplates | `0x2ef49f0` | Vec of 152-byte rows from `0x2ee5920`. Each has three strings, a keyword map and a role. |
| 53 | aqav2InterestHistory | `0x2efbad0` | Optional map of packed calendar days to 32-byte supply records |
| 54 | userStarState | `0x2f00880` | `0x20` B: `dexToState` L1Map<String, Option<UserStarDexState>> (BTreeMap leaf `0x130` B / internal `0x190` B or VecDeque stride `0x20`; 2-B value with niche byte `2 = null` else `isReduceOnly` +0, `isBackstopLiquidatorDepositAllowed` +1; writer `0x2f180e0` -> `0x2ec7990` -> `0x2eb5d00`, drop `0x2f02f50` -> `0x2f0b3a0`) |
| 35 | perpDexs | `0x2ef5530` | Vec of `0x110`-B Option<PerpDex> rows (None = `i64::MIN` at +0): name String +0x00, fullName String +0x18, assetToStreamingOiCap L1Map<String, f64> +0x30, subDeployers L1Map<SubDeployerVariant, BTreeSet<[u8;20]>> +0x50, assetToFundingMultiplier/InterestRate/Clamp +0x70/+0x90/+0xb0, deployer [u8;20] +0xd0, oracleUpdater Option<[u8;20]> +0xe4, feeRecipient Option<[u8;20]> +0xf9 (vec writer `0x2eb4e10`, row writer `0x2f151b0`, drop `0x2f02470` -> `0x2ee93d0`) |
| 36 | perpDexLimits | `0x2ef6430` | Option (None = `0x8000000000000001` at +0, `0x2ef648b`); coinToOiCap pairs +0 (32 B, below); f64 totalOiCap +0x20, oiSzCapPerPerp +0x28, maxTransferNtl +0x30 (writer `0x2f15410`) |

`replies.tsv` records the kind, input (f64 as bit patterns, strings as hex), arm, status,
header key, Content-Type and body for 293 replies. Its SHA-256 is
`b1ee5c98c5a8f2e1babc66527aacdf3e01ac6a10757e86cacabf826aa165f828`.
The header and first 279 rows retain their original SHA-256 of
`e22c51d46d380983c2a378fa742df0e401fe526dc8d3ced7bd34256e8d805f23`.
The header and first 242 rows retain their original SHA-256 of
`2f47451cf2691d88d3bc72d5768f7f0929de93c66924cebbacd7e37513457528`.
The header and first 214 rows retain their original SHA-256 of
`919ee85ee2bac597b8f19c6e469190e92f50a499067d02da2632fbe14effc7ec`.
The header and first 196 rows retain their original SHA-256 of
`7bfcbf5a9e887dcd059e858bd952237170c2eb230cd06f53c5523f632514c555`.
The header and first 182 rows retain their original SHA-256 of
`32c25b807232b28bc334e669c903a83efbe35da40364a5ee73087169645ab491`.
The header and first 167 rows retain their original SHA-256 of
`add5e755932f8f983c93b0ba3c8d7cc79dbc16a415f1d06214acbcf56389dd19`.
The header and first 152 rows retain their original SHA-256 of
`74ffb3bb13a976528001c088087972b16ebac720db9aaebb8dd5574821dc4cef`.
The header and first 137 rows retain their original SHA-256 of
`25579941e3b647e7b0753d9f3577dccc473624af49b48665236d9fd251fd6e7b`.
The header and first 129 rows retain their original SHA-256 of
`f85cecd7dba7180c9e0a73ebe3f222321d4c35311f3ff4fbbc997a1a2ffa3778`.
The header and first 121 rows retain their original SHA-256 of
`b2b68adba9f2d174d00f3eee9247bb14cb80bf83bc22c0018ea365803eec97d9`.
The header and first 115 rows retain their original SHA-256 of
`5c1fd674a5e70aca101ae5d3b126cb3a1ac90d1cda1b6cd1cfa7e4c77bd83e26`.
The header and first 109 rows retain their original SHA-256 of
`5a673cffb9c6ffaa53ca5f13d525521d63e61356721f0528e14ee0ead8c6b994`.

### Findings

1. **maxLeverage is one byte.** The tier writer `0x2f13a70` passes the field at +8 to
   `0x2ec0710`, which loads it with `movzbl (%rbx)` at `0x2ec07b9`. With the seven padding
   bytes after it set to `0xa5`, a tier of 255 gives `"maxLeverage":255`. The info-api model had
   `MarginTierEntry::max_leverage: u32`; the earlier emulation served `0x2ec0710` as a 4-byte
   read, which no vector up to 50 could reveal. Corrected to `u8`; the server's built-in margin
   table converts its ID (guarded below 50) with `u8::try_from`.
2. **Backspace and form feed are escaped by name.** The description
   `q"b\s/ <BS><FF>\n\r\t<01><1F><DEL> é€` becomes
   `q\"b\\s/ \b\f\n\r\t\u0001\u001f<DEL> é€` (serde_json's ESCAPE table, slot `0x64e13d8`;
   DEL and non-ASCII are copied). The `extended.rs` string writer produced `\u0008` and
   `\u000c`. Corrected. `handler.rs` `json_quote` has the same two arms; no vector here reaches it,
   so it is left for a packet that does.
3. The f64 text of every amount field matches `info_api::response::wire_amount` (now public for
   this test) for 0, -0, 123456.78, 1.23456789016, -6e-11, -4e-11, 999.99999999999, 2^-11, 1e21,
   2^70, ±inf and NaN, including `1180591620717411303424.0` for 2^70 and `0.0000000001` for 5e-11.
4. **A vote row is a 32-byte id, an amount and a one-byte choice, not two strings.** Its drop
   frees 48-byte rows and nothing inside them; `0x2ebd440` writes the id at +0 as `0x` and 64
   lowercase hex digits, `0x2ebb830` the u64 at +0x20, and `0x2ec27c0` the byte at +0x28 as
   `yes`, `no` or `abstain` (0, 1, 2). `GovernanceVoteEntry` held `id: String, choice: String`,
   which accepts replies the node cannot produce (the old fixture used the id `prop-1`). It now
   holds `id: [u8; 32]` and `choice: VoteChoice`. Choice bytes above 2 are not valid node state
   and are not recorded.
5. **Multi-sig signers are a set.** The authorized users are a `BTreeSet` of 20-byte addresses:
   map header `{root, height, length}` at +8, one leaf of 0xe8 bytes (keys from +8, length u16 at
   +0xe6) that the arm's drop (`0x2f0c9d0`) frees with that size. The writer walks it in key order,
   so the reply lists the users sorted and unique; a full leaf of 11 keys and an unsorted input
   list both come out sorted. `MultiSigSignersSnapshot::authorized_users` was a `Vec`, so a
   caller could emit any order; it is now a `BTreeSet<[u8; 20]>`, and the router fixture that
   expected insertion order (`0x55..`, `0x22..`) now expects `0x22..`, `0x55..`. Trees with
   internal nodes are exercised in the second version (finding 7).
6. The None arm of both auction replies writes the literal `null` straight into the buffer
   (`movl $0x6c6c756e` at `0x2effca6`); Some writes the five keys in the order the Rust writer uses.
7. **perpDexLimits (arm 36) matches, and its pairs container has two shapes.** The writer
   `0x2ebbe50` tests the first word of `coinToOiCap`: `i64::MIN` (`neg`/`jno` at `0x2ebbeff`)
   selects a `BTreeMap<String, f64>` with `{root, height, length}` at +8; any other value is a
   `VecDeque<(String, f64)>` `{cap, ptr, head, len}` of 32-byte rows (String +0, f64 +0x18), read
   from `head` and wrapping at `cap`. Tree nodes: keys from +8 (24 B), values from +0x110
   (`lea 0x110(%rax,%r12,8)` at `0x2eb3c5c`), parent_idx +0x168, len +0x16a, edges from +0x170;
   leaf 0x170 B, internal node 0x1d0 B, both freed with exactly those sizes by the code the arm runs. This
   is the repository's `L1Map` ring/tree shape (cf. `RE-012-i3921-perp-dex-limits-result-drop`)
   with an f64 value: each value goes through `0x2edf980`, the quoted decimal writer, so a pair
   is `["COIN","123.0"]`. Eight replies (None; empty ring; empty tree; a ring of capacity 4 with
   head 3 that wraps; a three-key leaf with `inf`/`NaN`/escaped coin; 13 keys over an internal
   root; 24 keys over three leaves) equal `perp_dex_limits_json` once the snapshot strings are
   the `wire_amount` text of the f64s and the pairs are listed in the node's iteration order
   (key order for the tree, head first for the ring). No Rust change was needed.
8. **Signer sets with internal nodes.** A 14-signer set (internal root, two leaves; internal node
   0x148 B freed with that size) comes out sorted through the writer below `0x2f19210` and
   equals `multisig_signers_json`.
9. **validatorL1Votes rows carry a tagged action and an optional voter set, not a string and
   weighted pairs.** The row writer `0x2ed6430` emits `expireTime` (u64 +0xd0, `0x2ebf720`),
   `action` (+0x20, `0x2ec30e0` -> `0x2ee2f60`), `votes` (+0, `0x2ec7bd0`) and `quorumReached`
   (byte +0xd8, `0x2ebc090`). The action's first word is a niche: a value above
   `0x800000000000000c` selects entry `word - 0x800000000000000d` of the table at `0x64233c`,
   whose arms write the one-letter keys at `0x6423e1` (`D Q C P G O E`; entry 5, `O`, is the
   dataful variant and is not built here). Read from the arms: D String +8; Q bool +8 and
   address +9 (written address first); C String +8, address +0x20; P and G String +8, bool +0x20
   (G joins P at `0x2ee325e`); E u64 token +8 and addresses at +0x10, +0x24, +0x38, +0x4c, written
   as an object `{"token","technicalStaker","treasuryStaker","treasuryEvmAddress",
   "evmRebalanceContract"}`. `votes` is `null` when the tag at +0 is 0, else the set's addresses
   in key order with no weights (an internal-node set of 14 voters included). Six replies, 11 rows
   over all six built variants, with every String, leaf and internal node freed at its size by the
   code the arm runs. `ValidatorL1VoteEntry` had `action: String` (written quoted) and
   `votes: Vec<([u8; 20], u64)>` (written as `[addr, weight]` pairs), which accepts replies #115
   cannot produce; the router fixture expected
   `"action":"registerAsset","votes":[["0x33..",10000]]`. Corrected: `action` is
   `ValidatorL1VoteAction` (the six variants above; names from
   `node115-alt-trading-action-deserialize`, inferred) and `votes` is
   `Option<BTreeSet<[u8; 20]>>`. The fixture now holds `{"P":["hip3",true]}` and `["0x33.."]`.
10. **userRole carries the related address.** The reply is a five-tag enum: 0 `missing`,
    1 `user`, 2 `agent` with `"data":{"user":<address +1>}`, 3 `vault`, 4 `subAccount` with
    `"data":{"master":<address +1>}` (`role` key `0x459e24`, `data` key `0x45a158`). The info-api
    handler stored a `String` per user and wrote only `{"role":<string>}`, so it could not produce
    the agent or sub-account replies. Corrected: `InfoStateSnapshot::user_roles` holds
    `UserRoleReply` (new, `extended.rs`) and the handler writes `UserRoleReply::to_json`; an
    unknown user is `Missing`, as before. (hl-node's own `http_server.rs` already wrote the data
    object; it is not changed.)
11. **perpsAtOpenInterestCap is a sorted set.** The payload is a `BTreeSet<String>`; the arm frees
    each leaf (0x118 B), internal node (0x178 B) and key at its size. The handler kept a `Vec` and
    wrote insertion order. Corrected: the snapshot field is a `BTreeSet<String>` written by the new
    `perps_at_open_interest_cap_json`, which also takes the `\b`/`\f` escapes of finding 2 (the
    handler's `json_quote` lacks them; it is no longer on this path). Five replies, including a
    13-key internal root and 24 keys over three leaves.
12. **perpCategories has the ring/tree container of coinToOiCap.** With `i64::MIN` first, a
    `BTreeMap<String, String>`; otherwise a `VecDeque<(String, String)>` written head first in
    ring order, unsorted (`[["zz","b"],["AA","a"],["mm",""]]` from a wrapped ring of capacity 3).
    `perp_categories_json` matches when given the node's iteration order; the snapshot's
    `BTreeMap` covers only the tree shape.
13. **The abstraction replies.** `userAbstraction` tags 0..4 are `default`, `disabled`,
    `dexAbstraction`, `portfolioMargin`, `unifiedAccount` (the last two in this order in the
    reply enum; text at `0x6420b6..0x6420e8`, `disabled` at `0x459bf8`). `userDexAbstraction` is `Option<bool>`: `false`
    (`0x642683`, 5 B), `true`, `null`; the constructor tests only zero and two, so any other byte
    also writes `true`. The handler's five strings and three dex answers match (compared through
    `InfoApiServer::handle_post` with a stored state that the handler maps to each reply value;
    that mapping, state tag to reply tag, is not tested against #115 here).
14. `maxMarketOrderNtls` rows are `[u8, f64]` written as `[25,"30000000.0"]`; the crate's fixed
    four-row reply equals the node bytes for the same rows, and the writer was split out as
    `max_market_order_ntls_rows_json` so arbitrary rows (255, -0.0, NaN, 2^70) are compared.
    `approvedBuilders` writes the vector in its stored order (not sorted), as
    `approved_builders_response` does. `fileSnapshot` replies `null`; the crate has no writer for
    it (its handler answers 500 because it cannot write files), so that row compares a literal.
15. **The reserve and annotation replies match without changes.** borrowLendReserveState writes
    its four f64 fields and four optional ones in the order of `BorrowLendReserveStateSnapshot`
    (None as `null`, `inf`/`NaN`/`-0.0` through the same f64 text). perpAnnotation and
    tokenAnnotation share the constructor `0x2ef81e0` (their drops differ only in the arm) and
    the writer `0x2f052a0`: `displayName` appears when Some (also when empty), `keywords` only
    when the Vec is non-empty, as `AssetAnnotationSnapshot::write_full_json` does. 14 replies,
    with every keyword String and the Vec freed at size.

### Arm 23, spotDeployState

The Rust handler returned a token row without its spot indices, either list of
genesis balances or the blacklist. The existing router test checked a prefix
and the start of the auction, so the truncated row passed. The
[public SDK type](https://github.com/nktkas/hyperliquid/blob/db80d598f6e4672edc090fe69994ecec97ebc980/src/api/info/_methods/spotDeployState.ts)
suggested those four fields. The expected bytes here come from #115.
For example, the first and fourth new cases yield `gasAuction: null` although
that SDK revision declares a non-null auction.

The [request map](../RE-001-i11361-w20-info-request-evidence/table.md)
links request 22 to tag 25 at `0x29749e8`. The selector subtracts two,
so the six new synthetic payloads take **reply arm 23**. The call at
`0x2f0144c` reaches `0x2ef89b0`. The writer `0x2f05e40` emits `states`
before `gasAuction`, although the auction comes first in memory. The
[projection](../RE-012-info-spot-projection-115/) and
[drop](../RE-012-i3921-info-api-collection-drops-115/) established the
row offsets and strides. The new replay interprets the entire reply from the
selector, including the row writer `0x2f05f60` and cleanup through `0x2f02e80`
and `0x2ee8750`. Addresses are unrebased ELF VAs.

| Field | Row offset | Writer | Element layout observed in the replay |
| --- | ---: | --- | --- |
| `spots` | 48 | `0x2f07120` | 8-byte unsigned index |
| `userGenesisBalances` | 96 | `0x2f07160` | 20-byte address, 4 padding bytes, f64 at +24 |
| `existingTokenGenesisBalances` | 120 | `0x2f07220` | 8-byte unsigned index and f64 at +8 |
| `blacklistUsers` | 144 | `0x2f071a0` | 20-byte address |

All four keys are present even when their vectors are empty. In the existing
TEST fixture this changes the response from 367 to 457 bytes. Populated rows
keep vector order, including spots `[9,2]`. Balances are quoted decimal text
paired with a lowercase hex address or an unquoted index. The token field
at +192 and both index writers preserve values above `u32::MAX`. The new
Rust fields therefore use `u64` for those identifiers. That width check
does not imply the state builder admits such IDs.

The six cases cover empty states with and without an auction, the original
fixture, populated arrays with absent options, wide IDs and escaped strings,
and two consecutive rows. The handler receives supplied snapshots. The next
question is how the state query selects and orders rows for a given user.

### Arm 52, outcomeTemplates

The existing Rust snapshot used a numeric ID, a free-form role and a list of strings.
A question with ID `"1"` and no keywords came back with `"id":1` and no `keywords` field.
The #115 reply has `"id":"1"` and `"keywords":[]`. A parent reference, a pair of side
names and the type of a keyword could not be represented by the old snapshot.

The six inputs follow the [stored row layout](../RE-012-info-outcome-projection-115/)
and [keyword map](../RE-012-info-outcome-keywords-115/). Addresses below are unrebased
ELF virtual addresses. For each input, `verify.py` interprets the collector at
`0x2ee5920` and its iterator at `0x2ee44b0` on a borrowed ring. The three-row case
spans both slices. The collector must leave the input bytes unchanged. Its owned
vector goes directly to the selector at payload offset +8 with discriminant 54.
The table at `0x642598` selects `0x2f01511`, which calls the constructor at
`0x2ef49f0` and then the vector destructor at `0x2f03a30`.

- `0x2eb5000` walks 152-byte rows. `0x2ee2640` writes `id`, `role`, `name`,
  `description` and `keywords` from offsets 0, 104, 24, 48 and 72 in that order.
- `0x2ee21c0` reads the first word of the role. When that word is a valid String
  capacity, the writer reads two adjacent strings and emits
  `{"standaloneOutcome":{"sideNames":["Yes","No"]}}`
  for the price case. The value `2^63` selects `"question"`. With `2^63 + 1` the
  String at role +8 supplies the parent in `{"questionOutcome":{"parent":"parent"}}`.
- The call at `0x2ee2727` includes the keyword array even when empty. The pair
  writer at `0x2eb6a40` keeps the order of the wrapped ring and walks the 13-key
  tree in key order. The hint writer at `0x2ee2ce0` maps tags 0 through 6 to
  `dateTime`, `date`, `string`, `shortString`, `hlPerp`, `uInt` and `uDecimal`.

`InfoApiServer::handle_post` now matches all six bodies, including escaped text in
IDs, side names, parents and keys. The snapshot takes keyword pairs in iteration
order. The test supplies the outer iterator and the selector tag. The timed
query, outer tree traversal, input admission and live state remain outside this
comparison. A separate check could supply the same rows through the outer tree
iterator at `0x2f07960`.

### Arm 53, aqav2InterestHistory

The Rust snapshot used a millisecond timestamp as the first item of each
pair. The #115 writer emits a quoted calendar date. For token 0 the old
fixture emitted `1710000000000` where the replay emits `"2024-03-09"`.
The supply, rate, interest and active flag match byte for byte. The
snapshot now supplies the day as text, like `DailyUserVlmEntry::date`.
The fixture chooses the UTC day containing the old example timestamp.
The writer does no clock or time-zone conversion.

The [request map](../RE-001-i11361-w20-info-request-evidence/table.md) links
request 53 to tag 55 at `0x2974a2b`. Slot 53 at `0x64266c` selects
`0x2f00d1e`, which calls `0x2efbad0`. All addresses are unrebased ELF VAs.
The [map comparison](../RE-012-info-interest-history-115/) identified
the key and value writers. For each nonempty history the new check
requires the interpreter to visit the map writer `0x2eb7720`, key writer
`0x2eac0b0`, callback `0x2f018c0`, Chrono formatter `0x1628bc0` through
slot `0x64e1158`, and supply writer `0x2f14150`.

The fixture gives the interpreter a four-byte Chrono 0.4.38 date packed
from year, ordinal and [year flags](../../../src/node115-base/vendor/chrono-0.4.38/src/naive/internals.rs).
For March 9, 2024 the bytes are `56 04 fd 00`. The Rust test independently
formats the input year, month and day and posts the request through
`InfoApiServer::handle_post`.

- [Lines 123–125](replies.tsv#L123-L125) distinguish an absent map
  (`2^63 + 1`, JSON `null`) from empty ring and tree maps (both `[]`).
- [Lines 126–128](replies.tsv#L126-L128) cover the original example and the
  same four dates in a wrapped ring and tree leaf. The latter two replies
  are identical. Ring rows have a 40-byte stride with the value at +8.
- [Line 129](replies.tsv#L129) crosses two leaves and their parent, ending
  on February 29, 2024. Values start at +0, the parent pointer at +0x160
  and keys at +0x168 (`0x2eb79a0`, `0x2eb7a60..0x2eb7a75`). Assuming the
  parent pointer was at +0 caused the interpreter to read outside the
  mapped data. The 408-byte leaves and 504-byte internal node agree with
  the [cleanup evidence](../RE-015-i3921-interest-map-unwind/).
- [Line 130](replies.tsv#L130) verifies zero padding and preservation of
  supplied iteration order using years 9999 and 0001.

These are synthetic writer inputs. Which days the live query stores,
their ordering policy and years outside 1–9999 remain untested. The next
question is how the state reader at `0x2a37270` selects the days.

### Arm 51, gossipPriorityAuctionStatus

Jump-table slot `0x642664` (discriminant `53 = 51 + 2`, request 51) jumps to arm
`0x2f0157e`, which calls constructor `0x2f003b0..0x2f0087b` on `payload+8` and then
drops the payload via `0x2f027b0..0x2f027f3`.

- **Outer `Option` niche (`i64::MIN` -> `null`).** `0x2f00404` runs `cmp (%r15), %r12`
  with `%r12 == 0` followed by `jno 0x2f00616`; `OF` is set iff the first word equals
  `0x8000000000000000` (`i64::MIN`, the `Vec` capacity niche). In that `None` branch
  `0x2f0040d..0x2f00446` copies 4 bytes `"null"` from `0x459f48`, and the destructor
  `0x2f027b7` (`neg %rax; jo 0x2f027f1`) returns without freeing. When present,
  `0x2f00616..0x2f006ef` emits `[`, calls `0x2eac810` on payload `+0`, emits `,`,
  calls `0x2eba7a0` on payload `+0x18`, and emits `]` (`0x642688`). On base
  `70dd2ba631`, `InfoStateSnapshot::gossip_priority_auction_status` was non-optional
  and defaulted to `[[],[]]`; corrected to `Option<GossipPriorityAuctionStatusSnapshot>`
  defaulting to `None` (`null`), with `gossip_priority_auction_status_json`.
- **Priority slots are 5-byte `Option<Ipv4Addr>` values, not 20-byte `0x...` addresses.**
  `0x2eac810..0x2eac9e0` reads `ptr` at `+0x08` and `len` at `+0x10`, walks the vector
  with stride 5 (`lea (%r12,%r12,4), %r12` at `0x2eac8bc`, advancing by 5 at
  `0x2eac8e0`/`0x2eac932`), emits literal `null` (`0x6c6c756e`) when tag byte `+0 == 0`,
  and passes `elem+1` to the IPv4 formatter `0x2ede2c0..0x2ede43e` when nonzero.
  `0x2ede2c0` prefills a 15-byte stack buffer with `'.'` (`0x2ede2cf`), formats octet 0
  inline across the three decimal-width branches (`<= 9`, `10..=99`, `>= 100`, using the
  two-digit table at `0x641fee`), calls `0x2ede5f0..0x2ede712` for octets 1–3, and
  quotes the result via `0x2ecabd0`. `0x2f027c2` frees the buffer with size `cap * 5`.
  On base `70dd2ba631`, `priority_slots` was `Vec<Option<[u8; 20]>>` writing 40-digit
  hex strings; corrected to `Vec<Option<Ipv4Addr>>`.
- **Auction rows are non-optional 56-byte `DeployAuctionStatus` records.**
  `0x2eba7a0..0x2eba8bd` walks payload `+0x18` with stride `0x38` (`imul $0x38` at
  `0x2eba7ef`, `add $0x38` at `0x2eba7f3`/`0x2eba82b`) and calls `0x2f05cc0..0x2f05e3d`
  directly without any `Option` wrapper; `0x2f027e4` frees the buffer with size
  `cap * 0x38`. On base `70dd2ba631`, `auctions` was
  `Vec<Option<DeployAuctionStatusSnapshot>>`; corrected to `Vec<DeployAuctionStatusSnapshot>`.
- [Lines 131–138](replies.tsv#L131-L138) cover `None` (`null`), empty `([],[])`,
  single `None` slot, the populated router fixture (`10.20.30.40`, `null`, and `GAS`),
  single IPv4 slot, mixed `None`/IPv4 slots exercising all three octet digit-width
  branches (`0`, `1`, `9`, `10`, `99`, `100`, `127`, `192`, `255`) in both `0x2ede2c0`
  and `0x2ede5f0`, empty slots with a populated auction, and multi-auction `0x38`-stride
  order and boundary `u64`/`f64` values (`u64::MAX`, `-0.0`, `2^70`, `1.23456789016`,
  `NaN`, `±inf`). Unused bytes in `None` payloads and `None` slots are filled with
  `0xa5`.

These are synthetic writer inputs; the state query and poll future (`0x2980c60`) that
produce `None` vs `Some` and populate live slots and auctions remain out of scope here.

### Arm 48, settledOutcome

Jump-table slot `0x642658` (discriminant `50 = 48 + 2`, request 48) jumps to arm
`0x2f00e91`, which copies `0x100` bytes from `payload+8` onto the stack via `memcpy`
(`0x2f00ea3`), calls constructor `0x2ef4da0..0x2ef517a`, and drops the payload via
`0x2f02240..0x2f02343`.

- **Two-layer niche discriminant (`0`, `1`, `2`, `3`) at `+0x00`.** The inner
  `question.question` field (`0x2f162c0..0x2f16494`) is a two-variant tagged enum with
  tag `0` emitting `{"active":<u64>}` (`0x644474`, len 6) and tag `1` emitting
  `{"settled":<u64>}` (`0x64447a`, len 7), reading its `u64` at `+0x08` through
  `0x2ee1ee0..0x2ee2092`. `Option<SettledOutcomeQuestionRef>` niche-packs `None` as tag `2`
  (`cmp $0x2, %r15d; je 0x2f167f8` at `0x2f167d0` omits `"question"` completely; drop
  `0x2f02304` skips freeing `+0x10`/`+0x28`), and outer `Option<SettledOutcome>`
  niche-packs `None` as tag `3` (`cmpl $0x3, (%r15)` at `0x2ef4dec` writes literal `null`
  `0x6c6c756e` at `0x2ef4df6`; drop `0x2f02247` returns immediately). On base
  `d3ea846cbe`, `settled_outcome_json` emitted `,"question":null` when `question` was `None`
  and wrote a bare `u32` id when `Some`; corrected to omit `"question"` when `None` and emit
  `{"active":<u64>}` / `{"settled":<u64>}` via `SettledOutcomeQuestionId`.
- **`settleFraction` is an `f64` formatted via `wire_amount`, not a raw `String`.**
  `0x2f16720..0x2f16872` writes `"spec"` (`+0x40`, `0x2ebdad0..0x2ebdc50` -> `0x2f16d90`),
  `"settleFraction"` (`+0xf8`, `0x2ebfd30..0x2ebfeb0` -> `0x2edf980..0x2edfa63`),
  `"details"` (`+0xe0`, `0x2ebc990..0x2ebcbb3`), and optional `"question"` (`+0x00`,
  `0x2ec9fe0..0x2eca1ba` -> `0x2f16fa0..0x2f170e6` -> `0x2ec66b0..0x2ec6830` ->
  `0x2f162c0`). `settleFraction` is always present and goes through `0x2edf980`
  (`wire_amount`), so `-0.0` formats as `"0.0"`, `2^70` as `"1180591620717411303424.0"`,
  and `NaN`/`±inf` as `"NaN"`/`"inf"`/`"-inf"`. On base `d3ea846cbe`,
  `SettledOutcomeSnapshot::settle_fraction` was a raw `String`; corrected to `f64`.
- **`spec` (`0x2f16d90..0x2f16f92`) has `u64` `outcome` and `[SideSpec; 2]` objects.**
  `spec` occupies `0xa0` bytes at payload `+0x40`: `name` (`+0x00`), `description`
  (`+0x18`), fixed two-element `sideSpecs` (`+0x30`, `0x2ebe140..0x2ebe2c0` ->
  `0x2f01c60..0x2f01d4e` calling `0x2f16640..0x2f16716` at `+0x00` and `+0x18` to emit
  `[{"name":"..."},{"name":"..."}]`), `quoteToken` (`+0x60`, `0x2ec25a0..0x2ec27b4`),
  optional `venue` (`+0x78`, `i64::MIN` = None omitted at `0x2f16ebf`, else
  `0x2ebb1b0..0x2ebb411`), `u64` `outcome` (`+0x90`, `0x2ebb830..0x2ebb9b3`), and `f64`
  `deployerFeeScale` (`+0x98`, total-order comparison at `0x2f16daf..0x2f16dc6` and
  `0x2f16ee7` skips only `+0.0` bits, keeping `-0.0` and tiny nonzeros). On base
  `d3ea846cbe`, `SettledOutcomeSnapshot::spec` reused `OutcomeSpecEntry` (`u32` outcome,
  `Vec<String>` writing bare strings `["YES","NO"]`), and `InfoStateSnapshot::settled_outcomes`
  indexed `u32` keys. Added `OutcomeSideSpec` and `SettledOutcomeSpec` for Arm 48 and
  widened `InfoStateSnapshot::settled_outcomes` to `BTreeMap<u64, SettledOutcomeSnapshot>`
  (leaving Arm 6 `OutcomeSpecEntry` untouched for its own packet).
- [Lines 139–146](replies.tsv#L139-L146) cover outer `None` (`null`), the populated router
  fixture (`Active(7)`, `venue: Some("hl")`, `deployerFeeScale: 0.5`, `settleFraction: 1.0`),
  standalone `question: None` (`venue: None`, `deployerFeeScale: +0.0` omitted,
  `settleFraction: -0.0` -> `"0.0"`), wide `u64` (`2^32 + 9`, `Settled(u64::MAX)`,
  `venue: Some("")`, `deployerFeeScale: -0.0` -> `"0.0"`), escaped and empty strings across
  the text fields with `1e-12` `deployerFeeScale`, `u64::MAX` outcome with `1.23456789016` and `2^70`,
  and `NaN`/`+inf`/`-inf`/`-6e-11`. Unused bytes in `None` payloads stay `0xa5`.

### Arm 49, settledQuestion

Jump-table slot `0x64265c` (discriminant `51 = 49 + 2`, request 49) jumps to arm
`0x2f00ef0`, which copies `0x58` bytes from `payload+8` onto the stack, calls constructor
`0x2ef7df0..0x2ef81d2`, and drops the payload via `0x2f02350..0x2f02391`.

- **Outer `Option` niche (`i64::MIN` -> `null`).** `0x2ef7e3e` runs `cmp (%r15), %rax` with
  `%rax == 0` followed by `jno 0x2ef8008`; overflow fires iff `name`'s capacity word at
  `+0x00` equals `i64::MIN`, writing literal `null` at `0x2ef7e47` while `0x2f02357`
  returns without freeing.
- **Full 64-bit identifiers and `BTreeSet<u64>` `namedOutcomes`.** `0x2f16880..0x2f169fd`
  writes `"question"` (`+0x30`, `u64` via `0x2ebb830..0x2ebb9b3`), `"name"` (`+0x00`),
  `"description"` (`+0x18`), `"fallbackOutcome"` (`+0x38`, `u64` via `0x2ebb830`), and
  `"namedOutcomes"` (`+0x40`, `{root, height, length}` walked in ascending key order by
  `0x2ec5f70..0x2ec646d` and freed by `0x2f0cfc0..0x2f0d29a`). B-tree leaf nodes are
  `0x68` bytes (parent `+0x00`, eleven `u64` keys from `+0x08`, `parent_idx` `+0x60`,
  `len` `+0x62`); internal nodes are `0xc8` bytes (twelve child edges from `+0x68`). On base
  `d3ea846cbe`, `SettledQuestionSnapshot` used `Option<u32>` `question`, `u32`
  `fallback_outcome`, and `Vec<u32>` `named_outcomes` (preserving unsorted order and
  duplicates), and `InfoStateSnapshot::settled_questions` indexed `u32` keys. Widened
  `question` to `Option<u64>` (retaining the `0x29738e0` `None -> null` service rule),
  `fallback_outcome` to `u64`, `named_outcomes` to `BTreeSet<u64>`, and
  `InfoStateSnapshot::settled_questions` to `BTreeMap<u64, SettledQuestionSnapshot>`.
- [Lines 147–153](replies.tsv#L147-L153) cover outer `None` (`null`), empty `namedOutcomes`
  with empty strings and `0` IDs, the single-outcome router fixture, wide `u64` IDs
  (`u64::MAX`, `2^32 + 5`), escaped strings with a full 11-key single leaf, a 14-key
  height-1 tree (internal root + 2 leaves), and a 24-key height-1 tree (internal root + 3
  leaves), with every leaf (`0x68` B) and internal node (`0xc8` B) freed at exact size.

These are synthetic writer inputs; the `settledOutcome` inline future (`0x29698d0`) and
`settledQuestion` state query (`0x2a3a2c0`) that load live or RocksDB records remain out of
scope here.

### Arm 39, borrowLendUserState

Jump-table slot `0x642634` (discriminant `41 = 39 + 2`, request 39) jumps to arm
`0x2f0139b`, which copies `0x38` bytes from `payload+8` onto the stack, calls constructor
`0x2ef5180..0x2ef552b`, and drops the payload via `0x2f02b40..0x2f02b68`. All VA ranges below
are exact instruction-aligned half-open `[start, end)` FDE spans verified against GNU `objdump`.

- **Field order and memory layout (`0x2f0fd90..0x2f0fed3`).** In memory the `0x38`-byte struct
  stores `healthFactor: Option<f64>` at `+0x00` (16 B: `u8` tag `+0x00`, `f64` `+0x08`),
  `tokenToState: L1Map<u64, BorrowLendTokenState>` at `+0x10` (32 B), and
  `health: Option<BorrowLendHealth>` at `+0x30` (1 B). The writer emits `"tokenToState"`
  (`0x643e4e`, len 12 at `0x2f0fdd7`, via `0x2ebf8b0..0x2ebfae9` -> `0x2eae410..0x2eaee9a`),
  `"health"` (`0x643e5a`, len 6, via `0x2ebed90..0x2ebef6a` -> `0x2edeef0..0x2edf07f`), and
  `"healthFactor"` (`0x643e60`, len 12, via `0x2ec4170..0x2ec434e` -> `0x2edf980..0x2edfa63`).
- **`tokenToState` is `L1Map<u64, BorrowLendTokenState>` with optional `borrow` and `supply`.**
  `0x2ebf95f` (`neg %rcx; jno 0x2ebf988`) tests `i64::MIN` at `+0x10`: `i64::MIN` selects a
  `BTreeMap<u64, BorrowLendTokenState>` (`leaf` `0x278` B with eleven `0x30`-B values from
  `+0x00`, parent `+0x210`, eleven `u64` keys from `+0x218`, `parent_idx` `+0x270`, `len`
  `+0x272`; `internal` `0x2d8` B with twelve child edges from `+0x278`, edge step
  `add $0x280, %rcx` at `0x2eaeb35`; freed by `0x2f0e190..0x2f0e4e1`); any other first word
  selects a `VecDeque` of `0x38`-byte rows (`u64` token `+0x00` via `0x2ee1ee0..0x2ee2092`,
  `BorrowLendTokenState` `+0x08`, freed with `cap * 0x38` by `0x2f02b40`). Each token state
  (`0x2f0f940..0x2f0fa5c`) passes `"borrow"` (`+0x00`, `0x643e0c`) and `"supply"` (`+0x18`,
  `add $0x18, %rbx` at `0x2f0f99c`, `0x643e12`) to `0x2ebef70..0x2ebf14e`: `cmpb $0x0, (%rbx)`
  at `0x2ebf016` emits literal `null` (`0x6c6c756e` at `0x2ebf04c`), while nonzero calls
  `BorrowLendAmount` writer `0x2f0fc70..0x2f0fd8c` on `+0x08` (`"basis"` `+0x00` at `0x643e44`
  and `"value"` `+0x08` at `0x643e49`, `add $0x8, %rbx` at `0x2f0fccc`, both through
  `0x2ebfd30..0x2ebfeb0` -> `0x2edf980..0x2edfa63`).
- **`health` (`0..=4`) and `healthFactor` (`Option<f64>`).** `0x2ebee36` (`cmpb $0x4, (%rbx)`)
  writes literal `null` at `0x2ebee56` for tag `4`, else `0x2edeef0..0x2edf07f` switches via
  table `0x641f68` on `0..=3` to `"fullLiquidatable"` (`0x455890`), `"partialLiquidatable"`
  (`0x642170`), `"atRisk"` (`0x642183`), and `"healthy"` (`0x642189`). `0x2ec4216` tests the
  `healthFactor` tag byte (`0` -> `null` at `0x2ec424c`, nonzero -> `0x2edf980..0x2edfa63` on
  `+0x08`).
- **Rust fixes (`src/info-api/src/response/extended.rs`).** On base `d94b92e917`, (1)
  `BorrowLendTokenState::{borrow, supply}` were non-optional `BorrowLendAmount` (defaulting to
  `{"basis":"0.0","value":"0.0"}` and unable to emit `null`), (2) `token_to_state` held `u32`
  token keys instead of `u64`, and (3) `BorrowLendAmount::{basis, value}` and `health_factor`
  held raw `String` / `Option<String>` instead of `f64` / `Option<f64>` formatted through
  `wire_amount`. Corrected all three.
- [Lines 154–161](replies.tsv#L154-L161) cover empty ring with `health: null` / `healthFactor: null`,
  empty tree with `healthy` / `4.99`, the populated router fixture (ring), `BTreeMap` leaf with
  `borrow: null` / `supply: null` / both `null` and `atRisk`, wrapped ring (`cap=4, head=3`)
  with `u64::MAX` / `2^32 + 9` tokens, `partialLiquidatable` and boundary `f64` values (`-0.0`,
  `1.23456789016`, `2^70`, `1e21`, `-6e-11`, `5e-11`, `999.99999999999`), `fullLiquidatable`
  with `NaN`/`±inf`/`2^-11`, a 14-key height-1 tree (2 leaves), and a 24-key height-1 tree
  (3 leaves), with every node and ring buffer freed at exact size.

### Arm 41, allBorrowLendReserveStates (and Arm 40 `u64` map key)

Jump-table slot `0x64263c` (discriminant `43 = 41 + 2`, request 41) jumps to arm
`0x2f01138`, which passes `payload+8` to constructor `0x2ef94c0..0x2ef993c` and drops the
payload via `0x2f02740..0x2f02767`.

- **`L1Map<u64, Option<BorrowLendReserveState>>` (`0x2eb1f00..0x2eb29a8`).** `0x2ef9518`
  (`neg %rcx; jno 0x2ef9541`) tests `i64::MIN`: `i64::MIN` selects a `BTreeMap` (`leaf` `0x488` B
  with eleven `0x60`-B values from `+0x00`, parent `+0x420`, eleven `u64` keys from `+0x428`,
  `parent_idx` `+0x480`, `len` `+0x482`; `internal` `0x4e8` B with twelve edges from `+0x488`,
  edge step `add $0x490, %rcx` at `0x2eb2735`; freed by `0x2f0d460..0x2f0d7b1`); any other first
  word selects a `VecDeque` of `0x68`-byte rows (`lea 0x68(%rbx), %rbp` at `0x2eb263c`: `u64`
  token `+0x00` via `0x2ee1ee0..0x2ee2092`, `Option<BorrowLendReserveState>` `+0x08`; freed with
  `cap * 0x68` by `0x2f02740`).
- **Per-entry `Option` niche (`tag == 2` -> `[tok,null]`).** Both the `VecDeque` (`0x2eb245f`)
  and `BTreeMap` (`0x2eb2859`) paths run `cmpl $0x2` on the value's first dword: tag `2` jumps
  to `0x2eb2581` and writes literal `null` (`0x6c6c756e` at `0x2eb259c`), producing `[tok,null]`;
  any other tag calls the Arm 40 reserve writer `0x2f0fa60..0x2f0fc67`.
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On
  base `d94b92e917`, (1) `all_borrow_lend_reserve_states_json` accepted only non-optional
  `(u32, &BorrowLendReserveStateSnapshot)` and could not emit `[tok,null]` or `u64` keys above
  `u32::MAX`, and (2) `InfoStateSnapshot::borrow_lend_reserve_states` was keyed by `u32` (so
  Arm 40 `borrowLendReserveState` also dropped tokens `> u32::MAX` even though the handler
  parsed `u64`). Widened `all_borrow_lend_reserve_states_json` to
  `(u64, Option<&BorrowLendReserveStateSnapshot>)` and `InfoStateSnapshot::borrow_lend_reserve_states`
  to `BTreeMap<u64, Option<BorrowLendReserveStateSnapshot>>`, updating both Arm 40 and Arm 41
  handler arms.
- [Lines 162–168](replies.tsv#L162-L168) cover empty ring, empty tree, the single-reserve router
  fixture, a tree leaf mixing `None` `[0,null]` / `[u64::MAX,null]` with wide `2^32 + 7` zero
  reserve, a wrapped ring (`cap=4, head=3`) preserving unsorted ring order (`u64::MAX`, `2 -> null`,
  `2^32 + 5`) and edge `f64` values, a 14-key height-1 tree (2 leaves), and a 24-key height-1
  tree (3 leaves), with every node and ring buffer freed at exact size.

These are synthetic writer inputs; the live state queries that populate `borrowLendUserState`
and `allBorrowLendReserveStates` remain out of scope here.

### Arm 10, openOrders

Jump-table slot `0x6425c0` (discriminant `12 = 10 + 2`, request 9) jumps to arm `0x2f01282`,
which passes `payload+8` to constructor `0x2efe900..0x2efecab` and drops the vector via
`0x2f039b0..0x2f03a28` (freeing each row's `coin` String at `+0x00` and the `cap * 0x58` buffer).
All VA ranges below are exact instruction-aligned half-open `[start, end)` FDE spans verified
against GNU `objdump`.

- **Row layout and field order (`0x2eaeea0..0x2eaefbd` -> `0x2f143b0..0x2f145b1`).** The vector
  writer walks `0x58`-byte rows and calls `0x2f143b0`, emitting: `"coin"` (`+0x00`, `0x459ec0`,
  via `0x2ec25a0`), `"side"` (`+0x40`, `0x45a034`, via `0x2ebe5c0..0x2ebe740` ->
  `0x2edfcf0..0x2edfdc9`, where `0` is `"B"` at `0x6422f6` and `1` is `"A"` at `0x6422f7`),
  `"limitPx"` (`+0x18`, `0x6442e4`, via `0x2ebfd30` -> `0x2edf980`), `"sz"` (`+0x20`, `0x6442eb`),
  `"oid"` (`+0x28`, `0x6442ed`, via thunk `0x2f160c0..0x2f160f7` -> `0x2ebb830`), `"timestamp"`
  (`+0x30`, `0x6442f0`, via `0x2ebf720`), and `"origSz"` (`+0x38`, `0x6442f9`, len 6 at
  `0x2f144e4`).
- **Conditional `reduceOnly` and `cloid` omission.** At `0x2f144f7..0x2f14500`,
  `lea 0x41(%rbx), %rcx; cmpb $0x0, (%rcx); je 0x2f1451f` skips `"reduceOnly"` (`0x6442ff`, len
  10, via `0x2ebc090`) completely when `false`. At `0x2f143bd` (`movzbl 0x42(%rdi), %ebp`) and
  `0x2f1451f` (`test %bpl, %bpl; je 0x2f14538`), `"cloid"` is omitted completely when tag byte
  `+0x42` is `0`; when nonzero, `0x2f1452e` calls thunk `0x2f15f00..0x2f15f37` ->
  `0x2ec83c0..0x2ec85c0` (`mov $0x10, %ecx` at `0x2ec848c`) -> `0x2ede1b0..0x2ede2b4` -> GOT
  slot `0x64e4d08` -> `0x2eabb50..0x2eabcde`, formatting `"0x"` plus 32 lowercase hex digits
  (nibble table `0x455d40`) with leading zeros preserved.
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On
  base `5dd05729a9`, `openOrders` and `frontendOpenOrders` shared one 6-field `OpenOrderSummary`
  loop in `handler.rs` using `json_quote` (emitting `\u0008`/`\u000c` instead of `\b`/`\f`) and
  raw `String` prices/sizes, omitting `origSz`, `reduceOnly`, and `cloid` on `openOrders`.
  Replaced `OpenOrderSummary` with `OrderSide`, `OpenOrderSnapshot`, `open_orders_json`, and
  `FrontendOpenOrderSnapshot::to_open_order`, routing `openOrders` through `open_orders_json`
  with `wire_amount` and `write_json_str`.
- [Lines 169–175](replies.tsv#L169-L175) cover empty `[]`, the seeded BTC order (`reduceOnly:
  false`, `cloid: None`), `Sell` + `u64::MAX` `oid`/`timestamp` + `reduceOnly: true`, `Sell` +
  `reduceOnly: false` + leading-zero `cloid` (`0x0001..0f`), escaped `coin` (`\b`/`\f`/UTF-8) +
  `reduceOnly: true` + hex `cloid`, multi-row boundary `f64` values (`-0.0`, `1.23456789016`,
  `2^70`, `1e21`, `-6e-11`, `5e-11`, `NaN`, `±inf`) with independent `(side, reduceOnly)` pairs,
  and empty `coin` + all-zero `cloid` (`0x00..00`) + `2^-11` / `999.99999999999`.

### Arm 12, frontendOpenOrders

Jump-table slot `0x6425c8` (discriminant `14 = 12 + 2`, request 11) jumps to arm `0x2f00fad`,
which passes `payload+8` to constructor `0x2efc340..0x2efc6eb` and drops the vector via
`0x2f02e20..0x2f02e7c` -> slice drop `0x2eea880..0x2eea8f7` -> recursive element drop
`0x2ee7a10..0x2ee7b39` (freeing `coin` `+0x00`, `triggerCondition` `+0x18`, recursive `children`
`+0x30` with `cap * 0xa8`, `orderType` `+0x48`, and finally the outer `cap * 0xa8` buffer).

- **All 16 keys always emitted (`0x2ead460..0x2ead593` -> `0x2f15790..0x2f15ada`).** Each
  `0xa8`-byte row emits in order: `"coin"` (`+0x00`), `"side"` (`+0x90`), `"limitPx"` (`+0x60`),
  `"sz"` (`+0x68`), `"oid"` (`+0x70`), `"timestamp"` (`+0x78`), `"triggerCondition"` (`+0x18`,
  `0x456b20`, len 16 at `0x2f158d6`, via `0x2ebc990`), `"isTrigger"` (`+0x91`, `0x6443db`, via
  `0x2ebc090`), `"triggerPx"` (`+0x80`, `0x6443e4`), `"children"` (`+0x30`, `0x459108`, via
  recursive vec writer `0x2ebdc50..0x2ebdede`, stride `0xa8` at `0x2ebdd41`), `"isPositionTpsl"`
  (`+0x92`, `0x6443ed`), `"reduceOnly"` (`+0x93`, always emitted even when `false`),
  `"orderType"` (`+0x48`, `0x6443fb`), `"origSz"` (`+0x88`), `"tif"` (`+0xa5`), and `"cloid"`
  (`+0x94..+0xa5`, always emitted via `0x2f15f00..0x2f15f37` -> `0x2ec83c0..0x2ec85c0`, writing
  literal `null` at `0x2ec84be` when tag `0`).
- **`tif` (`Option<OrderTif>` niche at `+0xa5`).** Thunk `0x2f15f40..0x2f15f77` calls
  `0x2ec7570..0x2ec774a`, which tests `cmpb $0x5, (%rbx)` at `0x2ec7616`: tag `5` writes literal
  `null` at `0x2ec7636`, while `0..=4` dispatch through `0x2edf080..0x2edf256` (jump table
  `0x641f78`) to `"Alo"` (`0x642190`), `"Ioc"` (`0x642193`), `"Gtc"` (`0x642196`),
  `"FrontendMarket"` (`0x642199`), and `"LiquidationMarket"` (`0x6421a7`).
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On
  base `5dd05729a9`, `frontendOpenOrders` returned the same 6-field array as `openOrders`,
  missing all 10 frontend fields (`triggerCondition`, `isTrigger`, `triggerPx`, `children`,
  `isPositionTpsl`, `reduceOnly`, `orderType`, `origSz`, `tif`, `cloid`). Added `OrderTif`,
  `FrontendOpenOrderSnapshot`, and `frontend_open_orders_json`, updated
  `InfoStateSnapshot::open_orders` to `BTreeMap<[u8; 20], Vec<FrontendOpenOrderSnapshot>>`, and
  split `InfoRequestKind::FrontendOpenOrders` to serialize all 16 fields recursively.
- [Lines 176–183](replies.tsv#L176-L183) cover empty `[]`, the seeded BTC limit order (`tif:
  "Gtc"`, `cloid: null`), triggered stop-market order (`tif: null`, hex `cloid`), all five `tif`
  variants in one array, escaped and empty strings across `coin`/`triggerCondition`/`orderType`,
  boundary `f64` values across `limitPx`/`sz`/`triggerPx`/`origSz`, a 2-child bracket order
  (exercising the `0xa8` `children` loop step), and a 3-level nested order tree (`parent -> child
  -> grandchild`) with every recursive allocation freed at exact size.

These are synthetic writer inputs; the live order-book queries that populate `openOrders` and
`frontendOpenOrders` (including DEX filtering) remain out of scope here.

### Arm 11, exchangeStatus

Jump-table slot `0x6425c4` (discriminant `13 = 11 + 2`, request 10) jumps to arm `0x2f00ec1`,
which copies the `0x20`-byte struct from `payload+8` onto the stack (`0x2f00ec5..0x2f00ed8`),
calls constructor `0x2eff8a0..0x2effc4b` at `0x2f00ede`, and drops the payload via
`0x2f03140..0x2f031b9` at `0x2f00ee6` (testing `neg %rax; jo 0x2f031af` at `0x2f03149..0x2f03154`
and freeing each element string and the `cap * 0x18` vector buffer on `Some`).

- **Struct layout and niche (`0x2f06da0..0x2f06ebc`).** Emits `"specialStatuses"` (`+0x00..+0x18`,
  `0x6434d5`, len 15 at `0x2f06de3`, via `0x2ebfeb0..0x2ec008f`) followed by `"time"`
  (`+0x18..+0x20`, `0x459e8c`, len 4 at `0x2f06e0c`, `u64` via `0x2ebf720`). At
  `0x2ebff59..0x2ebff60`, `xor %eax, %eax; cmp (%rbx), %rax; jno 0x2ebff89` checks the
  `Option<Vec<String>>` niche `cap == 0x8000000000000000` (`i64::MIN`): `None` writes literal
  `null` at `0x2ebff78`, while `Some` calls the shared `Vec<String>` writer `0x2eca910..0x2ecab29`
  (element pointer load `mov 0x20(%r14,%r13,1), %r15` at `0x2eca9d0`, stride `0x18` at
  `0x2ecaa25`, string escaper `0x2ecabd0` with `\b`/`\f` names).
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On
  base `8f33706892`, `InfoRequestKind::ExchangeStatus` hardcoded
  `{"specialStatuses":null,"time":...}` in `handler.rs`, unable to serialize `Some(Vec<String>)`
  or escape special status strings. Added `ExchangeStatusSnapshot` and `exchange_status_json`
  (delegating to `write_exchange_status` and `write_str_slice`), added
  `InfoStateSnapshot::exchange_special_statuses: Option<Vec<String>>` (default `None`), and routed
  `InfoRequestKind::ExchangeStatus` through `exchange_status_json`.
- [Lines 184–188](replies.tsv#L184-L188) cover `None` (`specialStatuses: null`), `Some([])` with
  `time: 0`, single status `["maintenance"]`, multi-element `["halted","reduceOnly",""]` with
  `u64::MAX` `time`, and full `#115` escape/UTF-8 coverage (`\b`/`\f`/controls/DEL/non-ASCII).

### Arm 35, perpDexs

Jump-table slot `0x642624` (discriminant `37 = 35 + 2`, request 35) jumps to arm `0x2f00d56`,
which passes `payload+8` (`Vec<Option<PerpDex>>`) to constructor `0x2ef5530..0x2ef58db` at
`0x2f00d60` and drops the vector via `0x2f02470..0x2f02532` -> `0x2ee93d0..0x2ee9c26` (skipping
`None` rows where `+0x00 == i64::MIN` and dropping each `Some` row inline for `name`, `fullName`,
and the four `assetTo*` `VecDeque` rings, calling `0x2f0a890..0x2f0ac3a` to drop `assetTo*`
`BTreeMap<String, f64>` trees, `0x2ee16e0..0x2ee17f6` to drop `subDeployers` `VecDeque` ring
elements via `0x2f0c9d0..0x2f0cd1d`, and `0x2f0cd20..0x2f0cdee` to drop `subDeployers` `BTreeMap`
trees via iterator `0x2f099c0..0x2f09d6a` and `BTreeSet<[u8; 20]>` drop `0x2f0c9d0..0x2f0cd1d`,
with unwind-only helper `0x2f08b80..0x2f08be2` at `0x2f0cddb`).

- **Outer `Option<PerpDex>` sequence (`0x2eb4e10..0x2eb4ffa`).** Walks `0x110`-byte rows (`add
  $0x110, %r14` at `0x2eb4f46`). The outer `Option` uses the `name: String` capacity niche
  `+0x00 == 0x8000000000000000` (`xor %eax, %eax; cmp (%r14), %rax; jno 0x2eb4e74` at
  `0x2eb4e48..0x2eb4e4f` for row 0 and `cmp %r13, (%r14); jne 0x2eb4ee0` at `0x2eb4f1b..0x2eb4f20`
  in the loop): `None` writes literal `null` (`0x2eb4e63` / `0x2eb4f37`), while `Some` calls row
  writer `0x2f151b0..0x2f1540b`.
- **All 10 `PerpDex` keys (`0x2f151b0..0x2f1540b`).** Emitted in wire order: `"name"` (`+0x00`,
  `0x45a108`, len 4, `String`, via `0x2ebc990`), `"fullName"` (`+0x18`, `0x458e40`, len 8, via
  `0x2ebc990`), `"deployer"` (`+0xd0`, `0x4592b8`, len 8, `[u8; 20]`, via `0x2ec45d0..0x2ec4772`
  -> `0x2ede1b0`), `"oracleUpdater"` (`+0xe4`, `0x64430e`, len 13 at `0x2f15286`,
  `Option<[u8; 20]>` 21 B, via `0x2ebbc50..0x2ebbe4e`, tag `0` at `0x2ebbcf9` writes `null` at
  `0x2ebbd4c`), `"feeRecipient"` (`+0xf9`, `0x64431b`, len 12, `Option<[u8; 20]>` 21 B, via
  `0x2ebbc50..0x2ebbe4e`; 2 B tail pad completes `0x110`), `"assetToStreamingOiCap"` (`+0x30`,
  `0x644327`, len 21, `L1Map<String, f64>`, via `0x2ebbe50..0x2ebc087` -> `0x2eb3470`),
  `"subDeployers"` (`+0x50`, `0x64433c`, len 12 at `0x2f1608f`, via thunk `0x2f16080..0x2f160b7`
  -> `0x2ebfaf0..0x2ebfd27` -> `0x2eafcb0..0x2eb079d`), `"assetToFundingMultiplier"` (`+0x70`,
  `0x644348`, len 24, via `0x2ebbe50`), `"assetToFundingInterestRate"` (`+0x90`, `0x644360`, len
  26, via `0x2ebbe50`), and `"assetToFundingClamp"` (`+0xb0`, `0x64437a`, len 19 at `0x2f15380`,
  via `0x2ebbe50`).
- **`subDeployers` (`L1Map<SubDeployerVariant, BTreeSet<[u8; 20]>>`).** `0x2eafcb0..0x2eb079d`
  writes `[[variant, [addrs...]], ...]`: in `VecDeque` mode (cap != `i64::MIN`), stride `0x20`
  (`u8` tag `+0x00`, `BTreeSet<[u8; 20]>` `+0x08`); in `BTreeMap` mode (cap == `i64::MIN`), leaf
  `0x120` B (`parent` `+0x00`, 11 `BTreeSet<[u8; 20]>` values `+0x08..+0x110` stride `0x18`,
  `parent_idx` `+0x110`, `len` `+0x112`, 11 `u8` keys `+0x114..+0x11f`) and internal `0x180` B
  (`edges[12]` at `+0x120`, descended at `0x2eafe40`). Key writer `0x2edf260..0x2edf977` reads the
  tag byte at `(%rdi)`: tags `0..=7` wrap through `"hip3Star"` (`0x458d88`), inner jump table
  `0x641fcc`, and helper `0x2ecab30..0x2ecabc6` to emit `{"hip3Star":"<variant>"}`
  (`modifyApproval`, `modifyBackstopLiquidatorApproval`, `setReduceOnly`, `cancel`, `cancelAll`,
  `order`, `sendAsset`, `setOracle`), while tags `8..=22` dispatch through outer jump table
  `0x641f8c[0..=14]` (`lea -8(%r14), %eax` at `0x2edf269`) to emit plain JSON strings
  (`registerAsset`, `setOracle`, `insertMarginTable`, `setFeeRecipient`, `haltTrading`,
  `setMarginTableIds`, `setOpenInterestCaps`, `setFundingMultipliers`, `setMarginModes`,
  `setDeployerFees`, `setFundingInterestRates`, `disableDex`, `setPerpAnnotation`,
  `migrateDexQuoteToken`, `setFundingClamps`). Value writer `0x2eca450..0x2eca90f` walks
  `BTreeSet<[u8; 20]>` (leaf `0xe8` B, internal `0x148` B) in ascending byte order, formatting
  each address as lowercase `"0x"` + 40 hex digits via `0x2ede1b0`.
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On
  base `8f33706892`, `InfoRequestKind::PerpDexs` emitted only `null` or `{"name":...}` via
  `json_quote` (emitting `\u0008`/`\u000c` instead of `\b`/`\f` and omitting all 9 other fields).
  Added `Hip3StarSubDeployerVariant`, `SubDeployerVariant`, `PerpDexSnapshot`, and
  `perp_dexs_json`, added `InfoStateSnapshot::perp_dex_entries: Vec<Option<PerpDexSnapshot>>`
  (default `vec![None]`, keeping `perp_dexs: Vec<String>` intact for `dex_name_refused`), and
  routed `InfoRequestKind::PerpDexs` through `perp_dexs_json`.
- [Lines 189–197](replies.tsv#L189-L197) cover empty `[]`, `[null]`, `[null, xyz]` with empty
  maps and `null` optional addresses, wrapped `VecDeque` rings + boundary `f64`s (`-0.0`,
  `1.23456789016`, `2^70`, `NaN`, `±inf`, `2^-11`) + trailing `null`, all 8 `hip3Star` variants
  `0..=7` (single-leaf B-tree), all 15 plain variants `8..=22` (2-level B-tree `subDeployers` +
  2-level 12-address `BTreeSet<[u8; 20]>`), 2-level 12-entry `L1Map<String, f64>` B-tree
  (`assetToStreamingOiCap`) + boundary `f64`s (`-6e-11`, `5e-11`, `999.99999999999`, `1e21`), full
  escape/UTF-8 coverage across names and coin keys, and multi-entry `[null, d1, null, d2]`
  contrasting plain `"setOracle"` vs `{"hip3Star":"setOracle"}`.

These are synthetic writer inputs; the live exchange queries that populate `exchangeStatus` and
`perpDexs` remain out of scope here.

### Arm 6, outcomeMeta

Jump-table slot `0x6425b0` (discriminant `8 = 6 + 2`, request 5) jumps to arm `0x2f0123b`, which
loads the `Arc<OutcomeMeta>` pointer from `payload+8`, calls constructor `0x2efecb0..0x2eff05f` at
`0x2f01249`, and then decrements the strong count at `0x2f0124e..0x2f01261` (`lock decq (%r14);
jne 0x2f01595; mov %rsp, %rdi; call *0x64e5f88`), dispatching via GOT slot `0x64e5f88` to
`Arc::drop_slow` `0x2ee4040..0x2ee4219`. `0x2ee4040` frees `outcomes` elements via
`0x2ee7540..0x2ee75cc` and their buffer, `questions` via slice drop `0x2eea9c0..0x2eeaa74` (which
drops both `BTreeSet<u64>` fields via `0x2f0cfc0..0x2f0d29a`) and its buffer, `deployers` elements
via `0x2ee8050..0x2ee80d8` (which frees `venue` at `+0x00` and either tail-jumps to
`0x2f0cd20..0x2f0cdee` for `BTreeMap` `subDeployers` via `0x2f099c0..0x2f09d6a` and
`0x2f0c9d0..0x2f0cd1d`, or calls `0x2ee16e0..0x2ee17f6` -> `0x2f0c9d0..0x2f0cd1d` and frees the
`cap * 0x20` ring buffer) and their buffer, and finally frees the `0x60`-byte `ArcInner` block
(`strong=1` at `+0x00`, `weak=1` at `+0x08`, `OutcomeMeta` `0x50` B at `+0x10`). All function
VA ranges below are exact instruction-aligned half-open `[start, end)` FDE spans verified against
GNU `objdump` (and inline sub-ranges are exact half-open instruction spans).

- **Top-level struct (`0x2f16a00..0x2f16b7a`).** Emits `"outcomes"` (`+0x00`, `0x459890`, len 8 at
  `0x2f16a65`, via `0x2ec5b60..0x2ec5dee`), `"questions"` (`+0x18`, `0x6444d1`, len 9 at
  `0x2f16a96`, via `0x2ec3740..0x2ec39c8`), `"deployers"` (`+0x30`, `0x6444da`, len 9 at
  `0x2f16ac0`, via `0x2ec9150..0x2ec93d8`), and optional `"feeScale"` (`+0x48`, `0x458d98`, len 8
  at `0x2f16aeb`, via `0x2ebfd30` -> `0x2edf980`). The total-order bit test at
  `0x2f16a1a..0x2f16a2e` and `0x2f16acf..0x2f16ad4` (`cmp %r15, %r12; je 0x2f16afd`) skips
  `"feeScale"` iff the raw `f64` bits equal `+0.0` (`0x0000000000000000`), keeping `-0.0`
  (`"0.0"`), tiny nonzeros (`1e-12` -> `"0.0"`), `NaN`, and `±inf`.
- **Outcome rows (`0x2f16b80..0x2f16d82`, stride `0xa0`).** Matches the Arm 48 `OutcomeSpec`
  layout and field order: `u64` `"outcome"` (`+0x90`, `0x2ebb830`), `"name"` (`+0x00`),
  `"description"` (`+0x18`), fixed two-element `"sideSpecs"` (`+0x30`, `0x2ebe140` -> `0x2f01c60`
  -> `0x2f16640`, emitting `[{"name":"..."},{"name":"..."}]`), `"quoteToken"` (`+0x60`,
  `0x2ec25a0`), optional `"venue"` (`+0x78`, omitted iff `i64::MIN` at `0x2f16caf..0x2f16cb4`,
  else `0x2ebb1b0`), and optional `"deployerFeeScale"` (`+0x98`, skipped iff bits == `+0.0` at
  `0x2f16b9f..0x2f16bb6` and `0x2f16cd7..0x2f16cdc`, else `0x2ebfd30`).
- **Question rows (`0x2f164a0..0x2f16638`, stride `0x70`).** Emits `u64` `"question"` (`+0x30`,
  `0x459478`, len 8, `0x2ebb830`), `"name"` (`+0x00`, `0x45a108`, `0x2ebc990`), `"description"`
  (`+0x18`, `0x644481`, len 11, `0x2ebc990`), `u64` `"fallbackOutcome"` (`+0x38`, `0x64448c`, len
  15, `0x2ebb830`), `BTreeSet<u64>` `"namedOutcomes"` (`+0x40`, via thunk `0x2f19950..0x2f19987`
  loading `0x64449b` len 13 at `0x2f19958..0x2f19964` -> `0x2ec5f70..0x2ec646d`), and
  `BTreeSet<u64>` `"settledNamedOutcomes"` (`+0x58`, `0x6444a8`, len 20 at `0x2f165ad`, via
  `0x2ec5f70..0x2ec646d`). Both sets use the Arm 49 `BTreeSet<u64>` node sizes (`0x68` B leaf,
  `0xc8` B internal) and emit sorted unique 64-bit identifiers.
- **Deployer rows (`0x2f16170..0x2f162bd`, stride `0x50`).** Emits `"deployer"` (`+0x38`,
  `0x4592b8`, len 8, `[u8; 20]` via `0x2ec45d0`), `"venue"` (`+0x00`, `0x644458`, len 5,
  `0x2ebc990`), conditional `"deactivated"` (`+0x4c`, `0x64445d`, len 11 at `0x2f16212`, `bool`
  via `0x2ebc090`, skipped completely when `false` at `0x2f161f9..0x2f161fe`), and `"subDeployers"`
  (`+0x18`, `0x644468`, len 12, `L1Map<OutcomeSubDeployerVariant, BTreeSet<[u8; 20]>>` via
  `0x2ec5180..0x2ec53b7` -> `0x2ead7e0..0x2eae2cd`). `subDeployers` shares the Arm 35 `L1Map`
  ring (`stride 0x20`) and `BTreeMap` (`0x120` B leaf, `0x180` B internal) layouts, with key
  writer `0x2eded10..0x2edeef0` dispatching tags `0..=4` via jump table `0x641f54` to
  `"registerAndAssociateNamedOutcomeFromTemplate"` (`0x6420e8`, len 44),
  `"registerQuestionFromTemplate"` (`0x642114`, len 28),
  `"registerStandaloneOutcomeFromTemplate"` (`0x642130`, len 37), `"settleOutcome"` (`0x642155`,
  len 13), and `"settleQuestion"` (`0x642162`, len 14), paired with sorted address sets via
  `0x2eca450..0x2eca90f`.
- **Rust fixes (`src/info-api/src/response/extended.rs`).** On base `b46ee89f9b`, `outcomeMeta`
  had 7 wire bugs: (1) `OutcomeSpecEntry::side_specs` was `Vec<String>` emitting bare strings
  `["Yes","No"]` instead of `[OutcomeSideSpec; 2]` objects `[{"name":"Yes"},{"name":"No"}]`;
  (2) `OutcomeSpecEntry::outcome` and `OutcomeQuestionEntry::{question, fallback_outcome}` were
  `u32` instead of `u64`; (3) `OutcomeQuestionEntry` omitted `"namedOutcomes"` entirely; (4)
  `OutcomeQuestionEntry::settled_named_outcomes` was `Vec<u32>` instead of `BTreeSet<u64>`; (5)
  `OutcomeDeployerEntry` always emitted `"deactivated":false` instead of omitting when `false`;
  (6) `OutcomeDeployerEntry::sub_deployers` was `Vec<[u8; 20]>` emitting flat addresses instead of
  `Vec<(OutcomeSubDeployerVariant, BTreeSet<[u8; 20]>)>` pairs; and (7) no standalone
  `outcome_meta_json` writer existed. Corrected all 7 (adding `OutcomeSubDeployerVariant`,
  `outcome_meta_json`, and shared `write_u64_set`).
- [Lines 198–203](replies.tsv#L198-L203) cover empty `outcomeMeta` (`feeScale: +0.0` omitted),
  the populated router fixture (`outcome: 10`, `question: 7`, `deactivated: false` omitted,
  `subDeployers: [["settleOutcome", [...]]]`, `feeScale: 1.0`), `-0.0` fee preservation vs `+0.0`
  omission + wide `u64` IDs (`2^32 + 10`) + `deactivated: true` + wrapped `VecDeque`
  `subDeployers` (`cap=4, head=2`), 2-level 12-entry `BTreeSet<u64>`s (`namedOutcomes` and
  `settledNamedOutcomes` up to `u64::MAX`) + all 5 `OutcomeSubDeployerVariant`s `0..=4` in a
  `BTreeMap` with a 2-level 12-address `BTreeSet<[u8; 20]>`, full `#115` escape/UTF-8 coverage +
  `deployerFeeScale: 1.23456789016` + `feeScale: 1e-12` (`"0.0"`), and `NaN`/`+inf`/`-inf` fees
  with empty `BTreeMap` vs empty `VecDeque` `subDeployers`.

### Arm 54, userStarState

Jump-table slot `0x642670` (discriminant `56 = 54 + 2`, request 54) jumps to arm `0x2f014e2`,
which copies the `0x20`-byte `L1Map<String, Option<UserStarDexState>>` from `payload+8` onto the
stack, calls constructor `0x2f00880..0x2f00c2b` at `0x2f014ff`, and drops the payload via
`0x2f02f50..0x2f03134` at `0x2f01507` (freeing `VecDeque` string keys and the `cap * 0x20` ring
buffer, or walking `BTreeMap` nodes via `0x2f0b3a0..0x2f0b74a` and freeing keys and `0x130`/`0x190`
B nodes).

- **Struct and `L1Map<String, Option<UserStarDexState>>` (`0x2f180e0..0x2f181b6` ->
  `0x2ec7990..0x2ec7bc7` -> `0x2eb5d00..0x2eb68f6`).** Emits `{"dexToState":[...]}` (`0x64452c`,
  len 10 at `0x2f1811c`). In `VecDeque` mode (cap != `i64::MIN`), rows have stride `0x20`
  (`String` `+0x00`, 2-byte `Option<UserStarDexState>` `+0x18`); in `BTreeMap` mode (cap ==
  `i64::MIN`), leaf nodes are `0x130` B (`parent` `+0x00`, 11 `String` keys `+0x08..+0x110`,
  `parent_idx` `+0x110`, `len` `+0x112`, 11 2-byte values `+0x114..+0x12a`) and internal nodes are
  `0x190` B (`edges[12]` at `+0x130`, descended at `0x2eb5e90`).
- **2-byte `Option<UserStarDexState>` niche (`2 = null`) and value writer (`0x2f181c0..0x2f182db`).**
  Both the ring path (`cmpb $0x2, (%rdi); je 0x2eb6428` at `0x2eb60f6..0x2eb60ff`) and the tree
  path (`cmpb $0x2, (%r15); je 0x2eb6428` at `0x2eb6726..0x2eb6730`) treat byte `+0 == 2` as
  `None`, storing literal `"null"` (`0x6c6c756e` at `0x2eb643c..0x2eb6443`) to produce
  `[dex,null]`. When byte `+0` is `0` or `1`, `0x2f181c0` writes `"isReduceOnly"` (`+0x00`,
  `0x644536`, len 12 at `0x2f18203`, `0x2ebc090`) followed by `"isBackstopLiquidatorDepositAllowed"`
  (`+0x01`, `0x644542`, len 34 at `0x2f1822b`, `0x2ebc090`).
- **Rust fixes (`src/info-api/src/response/extended.rs`).** On base `b46ee89f9b`,
  `UserStarStateSnapshot::dex_to_state` was `Vec<(String, UserStarDexState)>`, unable to represent
  `[dex,null]` entries. Changed `dex_to_state` to `Vec<(String, Option<UserStarDexState>)>` and
  added `user_star_state_json`.
- [Lines 204–208](replies.tsv#L204-L208) cover empty `dexToState: []`, the router fixture mixed
  with `["xyz",null]`, a wrapped `VecDeque` (`cap=5, head=3`) exercising all 4 `(bool, bool)`
  combinations plus `null`, a 2-level 12-entry `BTreeMap` (`d00..d11`) exercising internal edge
  descent at `+0x130`, and full `#115` escape/UTF-8 DEX key coverage alongside `["",null]`.

### Arm 17, leadingVaults

Jump-table slot `0x6425dc` (discriminant `19 = 17 + 2`, request 16) jumps to arm `0x2f0111c`,
which passes `payload+8` to constructor `0x2efa530..0x2efa8db` at `0x2f01126` and drops the vector
via `0x2f02ac0..0x2f02b3c` at `0x2f0112e` (freeing each row's `name` String at `+0x00` and the
`cap * 0x30` buffer).

- **Vector and row layout (`0x2eb4cf0..0x2eb4e0d` -> `0x2ed8b10..0x2ed8c29`).** Walks `0x30`-byte
  rows (`add $0x30, %r14` at `0x2eb4d47`/`0x2eb4d7b`): in memory `name` String sits at `+0x00` and
  `address` `[u8; 20]` at `+0x18`, while `0x2ed8b10` emits `"address"` (`+0x18`, `0x641cb0`, len 7
  at `0x2ed8b57`, via `0x2ec45d0`) first and `"name"` (`+0x00`, `0x45a108`, len 4 at `0x2ed8b79`,
  via `0x2ebc990`) second.
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On base
  `b46ee89f9b`, `InfoRequestKind::LeadingVaults` formatted rows inline in `handler.rs` with
  `write_quoted_text`, emitting `\u0008`/`\u000c` instead of `\b`/`\f`. Added `LeadingVaultEntry`
  and `leading_vaults_json` (using `write_json_str`) and routed `InfoRequestKind::LeadingVaults`
  through it.
- [Lines 209–211](replies.tsv#L209-L211) cover empty `[]`, three vaults preserving vector order
  with zero/max addresses and empty name, and full `#115` escape/UTF-8 coverage (`\b`/`\f`/DEL/UTF-8).

### Arm 18, extraAgents

Jump-table slot `0x6425e0` (discriminant `20 = 18 + 2`, request 17) jumps to arm `0x2f01266`,
which passes `payload+8` to constructor `0x2efb080..0x2efb42b` at `0x2f01270` and drops the vector
via `0x2f03930..0x2f039a8` at `0x2f01278` (freeing each row's `name` String at `+0x10` and the
`cap * 0x40` buffer).

- **Vector and row layout (`0x2eb9ac0..0x2eb9bdd` -> `0x2ed7770..0x2ed78b3`).** Walks `0x40`-byte
  rows (`add $0x40, %r14` at `0x2eb9b13`/`0x2eb9b4b`): in memory `validUntil: Option<u64>` sits at
  `+0x00` (16 B: tag `u64` `+0x00`, value `u64` `+0x08`), `name` String at `+0x10`, and `address`
  `[u8; 20]` at `+0x28`. `0x2ed7770` emits `"name"` (`+0x10`, `0x45a108`, len 4, `0x2ebc990`),
  `"address"` (`+0x28`, `0x641cb0`, len 7, `0x2ec45d0`), and `"validUntil"` (`+0x00`, `0x641cb7`,
  len 10 at `0x2ed7803`, via `0x2ec8740..0x2ec8923`). At `0x2ec87f0..0x2ec87f6` (`cmp $0x1, %r14;
  jne 0x2ec87fd`), tag `1` calls `0x2eac1f0..0x2eac3a2` to write the decimal `u64`, while tag `0`
  stores literal `"null"` (`0x6c6c756e` at `0x2ec8815..0x2ec881c`).
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On base
  `b46ee89f9b`, `InfoRequestKind::ExtraAgents` formatted rows inline in `handler.rs` with
  `write_quoted_text` (emitting `\u0008`/`\u000c` instead of `\b`/`\f`). Added `ExtraAgentEntry`
  and `extra_agents_json` (with full `Option<u64>` `valid_until` and `write_json_str`) and routed
  `InfoRequestKind::ExtraAgents` through it while keeping `ExtraAgentSnapshot`'s `#115` calendar
  conversion intact.
- [Lines 212–215](replies.tsv#L212-L215) cover empty `[]`, active millisecond expiry alongside
  `validUntil: null` and zero address, `0` and `u64::MAX` boundaries, and full `#115` escape/UTF-8
  coverage in `name` alongside `validUntil: null`.

These are synthetic writer inputs; the live exchange queries that populate `outcomeMeta`,
`userStarState`, `leadingVaults` and `extraAgents` remain out of scope here.

### Arm 3, meta

Jump-table slot `0x6425a4` (discriminant `5 = 3 + 2`, request 3) jumps to arm `0x2f01075`, which
copies the `0x40`-byte `PerpMeta` payload from `payload+8` to the stack, calls constructor
`0x2efda40..0x2efddeb` at `0x2f010a6`, and drops the payload via `0x2f02b70..0x2f02c47` at
`0x2f010ae`.

- **Top-level layout (`0x2f18910..0x2f18a5d`).** Emits `"universe"` (`+0x00`, `0x2ec9bd0..0x2ec9e58`),
  optional `"marginTables"` (`+0x18..+0x38`, skipped iff `len` at `+0x30` is `0` at `0x2f18974`;
  serialized by `0x2ec6470..0x2ec66a9` -> `0x2eb8dd0..0x2eb9873` as `[[id, MarginTable], ...]`),
  and `"collateralToken"` (`u64` at `+0x38`, `0x2ebb830`). `marginTables` is `L1Map<u32, MarginTable>`:
  either a `BTreeMap` (`i64::MIN` tag; leaf `0x248` B with 11 `0x30`-B `MarginTable` values at `+0`,
  `parent` `+0x210`, 11 `u32` keys at `+0x218`, `parent_idx` `+0x244`, `len` `+0x246`, internal `0x2a8` B;
  dropped by `0x2f0d370..0x2f0d45f` -> `0x2f0a4d0..0x2f0a88e`) or a `VecDeque` ring of `0x38`-B rows
  (`u32` key `+0`, `MarginTable` `+0x08`; dropped by `0x2ee1bb0..0x2ee1cb7`). Keys use `0x2ede440`
  and values reuse arm 34's `MarginTable` writer `0x2f13b90..0x2f13cac`.
- **Entry layout (`0x2f186b0..0x2f1890c`, `0x40` B per row).** Always emits `"szDecimals"` (`u8`
  `+0x3d`, `0x2ec7750`), `"name"` (`String` `+0x10`, `0x2ec25a0`), `"maxLeverage"` (`u8` `+0x3c`,
  `0x2ec0710`), and `"marginTableId"` (`u32` `+0x28`, `0x2ec2190` -> `0x2ede440`), followed by six
  independently skipped optional fields:
  - `"onlyIsolated":true` (`+0x38`, skipped when `0` at `0x2f187bb`);
  - `"isDelisted":true` (`+0x39`, skipped when `0` at `0x2f187ee`);
  - `"marginMode"` (`+0x3a`, skipped when `0` [`Normal`] at `0x2f18821`; `1` -> `"noCross"`, `2` ->
    `"strictIsolated"` via `0x2f19810` -> `0x2ec8930` -> `0x2edfbb0`, strings at `0x6422db..0x6422f6`);
  - `"growthMode"` (`+0x3b`, skipped when `1` [`Disabled`] at `0x2f1883d`; `0` -> `"enabled"`, `2` ->
    `"blocked"` via `0x2f19850` -> `0x2ec3be0` -> `0x2edfa70`, strings at `0x6422cd..0x6422db`);
  - `"lastFeeScaleChangeTime"` (`Option<chrono::NaiveDateTime>` 12 B at `+0x2c..+0x38`, skipped when
    packed `NaiveDate` at `+0x2c == 0` at `0x2f18856`; serialized by `0x2f19890` -> `0x2ec99e0` ->
    `0x2eabf70..0x2eac0a2` -> `0x2f06ec0..0x2f06f11`, calling GOT `0x64e1158` -> `0x1628bc0`
    `NaiveDate::fmt`, literal `'T'` at `0x2f06ee4`, and GOT `0x64e1160` -> `0x162a760..0x162a996`
    `NaiveTime::fmt`, formatting years `0..=9999` as `{:04}` and outside as `{:+05}`, fractional
    nanoseconds as 0/3/6/9 digits, and leap seconds `nanosecond >= 1_000_000_000` by incrementing
    seconds and subtracting `1_000_000_000`);
  - `"deployerFeeScale"` (`Option<f64>` at `+0x00..+0x10`, skipped when `u64` tag at `+0x00 == 0` at
    `0x2f18870`; serialized by `0x2f19910` -> `0x2ec4170` via `wire_amount`).
- **Rust fixes (`src/info-api/src/response.rs`, `src/info-api/src/handler.rs`,
  `src/hl-node/src/http_server.rs`).** On base `894bac0ac4`, `PerpMetaEntry` lacked `margin_mode`,
  `growth_mode`, `last_fee_scale_change_time` and `deployer_fee_scale`; `meta` had no `marginTables`
  support; and `handler::json_quote` emitted `\u0008`/`\u000c` instead of `\b`/`\f` (finding 2).
  Added `WireDateTime` (`response.rs`), `PerpMarginMode`, `PerpGrowthMode`, `PerpMetaSnapshot`,
  `InfoStateSnapshot::perp_margin_tables`, `perp_meta_snapshot_json`, updated `json_quote` to escape
  `\x08` -> `\b` and `\x0c` -> `\f`, kept `perp_meta_json` backwards-compatible, and added
  `..PerpMetaEntry::default()` at the two `http_server.rs` struct literals.
- [Lines 216–222](replies.tsv#L216-L222) cover empty universe/ring/tree with `collateralToken` `0`
  and `u64::MAX`, wrapped `marginTables` ring with `u32::MAX` ID and `u8::MAX` `maxLeverage`, all
  six optional `PerpMetaEntry` fields including leap-second `.500`, `year=0`/`-1`/`10000`, `us`/`ns`
  fractions, `NaN`/`±inf`, `\b`/`\f`/UTF-8 escapes, and a 13-entry height-1 `marginTables` BTreeMap.

### Arm 4, allPerpMetas

Jump-table slot `0x6425a8` (discriminant `6 = 4 + 2`, request 36) jumps to arm `0x2f00f46`, which
passes `payload+8` (`Vec<PerpMeta>`) to constructor `0x2efa8e0..0x2efac8b` at `0x2f00f50` and drops
the vector via `0x2f03b00..0x2f03bac` at `0x2f00f58` (per-element drop `0x2ee7e50..0x2ee7f27`).

- **Vector layout (`0x2eb99a0..0x2eb9abd`).** Walks `0x40`-byte `PerpMeta` elements (`add $0x40,
  %r14` at `0x2eb99f3`/`0x2eb9a2b`) and invokes arm 3's `0x2f18910` for each DEX.
- **Rust fixes (`src/info-api/src/handler.rs`).** On base `894bac0ac4`, `InfoRequestKind::AllPerpMetas`
  hardcoded a single-element `[perp_meta_json(...)]` array with no multi-DEX or `marginTables`
  support. Added `all_perp_metas_json` and `InfoStateSnapshot::all_perp_metas: Option<Vec<PerpMetaSnapshot>>`
  (falling back to the single primary DEX snapshot when `None`).
- [Lines 223–225](replies.tsv#L223-L225) cover `[]`, single DEX with `marginTables`, and a 3-DEX
  array mixing omitted `marginTables`, wrapped ring, BTreeMap, all optional entry fields, escapes,
  and `u64::MAX` `collateralToken`.

### Arm 5, spotMeta

Jump-table slot `0x6425ac` (discriminant `7 = 5 + 2`, request 4) jumps to arm `0x2f01170`, which
copies the `0x30`-byte `SpotMeta` payload to the stack, calls constructor `0x2ef5c90..0x2ef603b` at
`0x2f01197`, and drops the payload via `0x2f02c50..0x2f02d63` at `0x2f0119f`.

- **Layout (`0x2f190f0..0x2f1920c`).** Emits `"universe"` (`Vec<SpotMarket>` at `+0x00`, stride
  `0x38` B, `0x2ec8ec0` -> `0x2f18fa0`: `"tokens"` `[u64; 2]` `+0x18` via `0x2ec3260` -> `0x2f01d50`,
  `"name"` `+0x00`, `"index"` `u64` `+0x28`, `"isCanonical"` `bool` `+0x30`) and `"tokens"`
  (`Vec<SpotToken>` at `+0x18`, stride `0xa8` B, `0x2ec4b50` -> `0x2f18c00`: `"name"` `+0x00`,
  `"szDecimals"` `u8` `+0xa3`, `"weiDecimals"` `u8` `+0xa4`, `"index"` `u64` `+0x48`, `"tokenId"`
  `[u8; 16]` `+0x50` via `0x2f198d0` -> `0x2ec5830` -> `0x2ede1b0`, `"isCanonical"` `+0xa2`,
  `"evmContract"` `Option<EvmContract>` `+0x8c` via `0x2f199d0` -> `0x2ec6c10` -> `0x2ee3e00` /
  `0x2ec4900` [`i8` `evm_extra_wei_decimals`], `"fullName"` `Option<String>` `+0x18` [`null` when
  `i64::MIN`], `"deployerTradingFeeShare"` `f64` `+0x60` via `wire_amount`, optional `"deployerLabel"`
  `Option<String>` `+0x30` [skipped when `i64::MIN`], and optional `"debugDetails"`
  `Option<SpotTokenDebugDetails>` `+0x68..+0x89` [skipped when niche byte `2` at `+0x74` at
  `0x2f18ddd`; when present, `0x2f19990` -> `0x2ebafd0` -> `0x2f18e80` emits `"deployer"`
  `Option<[u8; 20]>` at `+0x74` via `0x2ebbc50` and `"deployTime"` `NaiveDateTime` at `+0x68` via
  `0x2ebacb0` -> `0x2eabf70` -> `0x2f06ec0`]).
- **Rust fixes (`src/info-api/src/response/spot_meta.rs`, `src/info-api/src/handler.rs`).** On base
  `894bac0ac4`, `SpotToken` lacked `debugDetails`, and `InfoRequestKind::SpotMeta` ignored
  `includeDebugDetails` and returned a raw `spot_meta_json` string. Added `SpotTokenDebugDetails`,
  `SpotToken::debug_details`, owned `SpotMarketSnapshot` / `SpotTokenSnapshot` / `SpotMetaSnapshot`
  (with `to_json(include_debug_details: bool)`), and `InfoStateSnapshot::spot_meta` wired to
  `includeDebugDetails` (stripping `debugDetails` unless `true`, preserving `spot_meta_json`
  fallback when `None`).
- [Lines 226–231](replies.tsv#L226-L231) cover empty `spotMeta`, standard `USDC`/`PURR`, signed `i8`
  `evm_extra_wei_decimals` boundaries (`12`, `-6`, `-128`, `127`), `debugDetails` with `deployer: null`
  and `0x...`, `NaiveDateTime` `0`/`3`/`6`/`9`-digit fractions, leap seconds, negative/`10000` years,
  leading-zero `tokenId`, `u64::MAX` indices, `\b`/`\f`/UTF-8 escapes, and `-0.0`/`2^70`/`NaN`/`±inf`
  fee shares.

### Arm 45, perpConciseAnnotations

Jump-table slot `0x64264c` (discriminant `47 = 45 + 2`, request 45) jumps to arm `0x2f0135c`, which
passes `payload+8` (`L1Map<String, ConciseAnnotation>`) to constructor `0x2efd200..0x2efd688` at
`0x2f01366` and drops it via `0x2f032b0..0x2f0331e` at `0x2f0136e`.

- **Map and value layout (`0x2eb9be0..0x2eba792` -> `0x2f05440..0x2f055a8`).** `BTreeMap` (`i64::MIN`
  tag: leaf `0x430` B, internal `0x490` B; keys `+0x08` stride `0x18`, values `+0x110` stride `0x48`,
  `parent_idx` `+0x428`, `len` `+0x42a`, edges `+0x430`; drop `0x2f0df30` -> `0x2f09250` -> `0x2f08bf0`)
  or `VecDeque` ring (stride `0x60` B: `String` `+0x00`, `ConciseAnnotation` `+0x18`; drop
  `0x2ee1cc0` -> `0x2edffd0`). `ConciseAnnotation` (`0x48` B) holds `category` `+0x00`, `keywords`
  `Vec<String>` `+0x18` (skipped when empty; `0x2ec2f40`), and `displayName` `Option<String>` `+0x30`
  (skipped when `i64::MIN`; `0x2ebb1b0`), emitted in order `category`, `displayName`, `keywords`.
- `perp_concise_annotations_json` matched `#115` cleanly with no Rust wire bug.
- [Lines 232–237](replies.tsv#L232-L237) cover empty ring/tree, omitted optionals, wrapped ring
  preserving head-first order, `\b`/`\f`/UTF-8 escapes, and a 13-entry height-1 BTreeMap.

### Arm 47, tokenConciseAnnotations

Jump-table slot `0x642654` (discriminant `49 = 47 + 2`, request 47) jumps to arm `0x2f00d3a`, which
passes `payload+8` (`L1Map<u64, ConciseAnnotation>`) to constructor `0x2eff060..0x2eff4e8` at
`0x2f00d44` and drops it via `0x2f03320..0x2f0338e` at `0x2f00d4c`.

- **Map layout (`0x2eb8340..0x2eb8dc5`).** `BTreeMap` (`i64::MIN` tag: leaf `0x380` B, internal
  `0x3e0` B; `u64` keys `+0x08` stride `8`, `0x48`-B values `+0x60`, `parent_idx` `+0x378`, `len`
  `+0x37a`, edges `+0x380`; drop `0x2f0de70` -> `0x2f09d70` -> `0x2f08bf0`) or `VecDeque` ring
  (stride `0x50` B: `u64` `+0x00`, `ConciseAnnotation` `+0x08`; drop `0x2ee1b00` -> `0x2edffd0`).
  Keys go through the `u64` serializer `0x2ee1ee0` and values through `0x2f05440`.
- **Rust fixes (`src/info-api/src/response/extended.rs`, `src/info-api/src/handler.rs`).** On base
  `894bac0ac4`, `token_concise_annotations_json`, `InfoStateSnapshot::token_annotations`, and
  `InfoStateSnapshot::hidden_tokens` narrowed token keys to `u32`, preventing tokens `> u32::MAX`
  from being represented or serialized. Widened all three to `u64`.
- [Lines 238–243](replies.tsv#L238-L243) cover empty ring/tree, small IDs, wrapped ring with
  `(1<<32)+7` and `u64::MAX`, `\b`/`\f`/UTF-8 escapes, and a 14-entry height-1 BTreeMap spanning `0`
  to `u64::MAX`.

These are synthetic writer inputs; the live exchange queries that populate `meta`, `allPerpMetas`,
`spotMeta`, `perpConciseAnnotations` and `tokenConciseAnnotations` remain out of scope here.

### Arm 8, clearinghouseState

Jump-table slot `0x6425b8` (discriminant `10 = 8 + 2`, request 7) jumps to arm `0x2f0129e`, which
copies the `0x70`-byte `ClearinghouseState` to the stack, calls constructor `0x2efa180..0x2efa52b`
at `0x2f012ed`, and drops the payload via `0x2f038b0..0x2f0392f` at `0x2f012f5`.

- **Layout (`0x2f13fb0..0x2f14148`).** Emits `marginSummary` (`+0x18`, `0x2ec59e0` -> `0x2f13cb0`),
  `crossMarginSummary` (`+0x38`, `0x2f13cb0`), `crossMaintenanceMarginUsed` (`+0x58`),
  `withdrawable` (`+0x60`), `assetPositions` (`+0x00`, `0x2f15e40` -> `0x2ec8ab0` -> `0x2ee20a0` ->
  `0x2ec9e60` -> `0x2f06b30`, `0x90`-B rows with `entryPx` `+0x00`, `liquidationPx` `+0x10`, `coin`
  `+0x20`, `leverage` `+0x38` [`0x2f061b0`], `szi`/`positionValue`/`unrealizedPnl`/`returnOnEquity`/
  `marginUsed` `+0x48..+0x70`, `cumFunding` `+0x70` [`0x2f070e0` -> `0x2f182e0`], `maxLeverage` `u8`
  `+0x88`), and `time` (`+0x68`). The reply serializer `0x2ec8ab0` writes every supplied row verbatim,
  including `szi == 0.0` and `-0.0` rows.
- **Rust addition (`src/info-api/src/response/extended.rs`).** Existing `clearinghouse_state_json`
  folds the `0x2c7fd9d` producer flat-position filter (`szi == 0.0` skipped) and stays unchanged for
  existing callers; added `clearinghouse_state_wire_json` matching `#115` `0x2f13fb0 -> 0x2ec8ab0`
  verbatim across all rows including `szi == 0.0` / `-0.0`.
- [Lines 244–248](replies.tsv#L244-L248) cover empty account, cross + isolated positions, verbatim
  flat `szi == 0.0`/`-0.0` rows alongside a live position, `\b`/`\f`/UTF-8 `coin` escapes with
  `u32::MAX` leverage and `u64::MAX` `time`, and `-0.0`/`2^70`/`NaN`/`±inf` floats.

### Arm 9, spotClearinghouseState

Jump-table slot `0x6425bc` (discriminant `11 = 9 + 2`, request 8) jumps to arm `0x2f00fc9`, which
copies the `0xa8`-byte `SpotClearinghouseState` via `memcpy`, calls constructor
`0x2efe550..0x2efe8fb` at `0x2f00fe7`, and drops the payload via `0x2f03f70..0x2f04118` at
`0x2f00fef` (`BTreeMap` drop `0x2f0d7c0..0x2f0db0d`).

- **Layout (`0x2f0eb30..0x2f0ed5c`).** Emits optional `portfolioMarginEnabled` (`+0xa0`, skipped
  when `false`), `balances` (`+0x10`, `0x2ebe740` -> `0x2f0e8c0`, `0x80`-B rows: `token`
  `Option<u64>` `+0x00`, `spotHold`/`ltv`/`borrowed`/`supplied` `Option<f64>` `+0x10..+0x50`, `coin`
  `+0x50`, `total`/`hold`/`entryNtl` `+0x68..+0x80`), optional `evmEscrows` (`+0x28`, skipped when
  empty; `0x2ec2310` -> `0x2f0e770`, `0x28`-B rows: `coin` `+0x00`, `token` `u64` `+0x18`, `total`
  `f64` `+0x20`), optional `portfolioMarginRatio` (`+0x00`), and three optional
  `L1Map<u64, f64>` maps at `+0x40`/`+0x60`/`+0x80` (`tokenToPortfolioBorrowRatio`,
  `tokenToPortfolioSupplyRatio`, `tokenToAvailableAfterMaintenance`; absent niche `(1<<63)+1`;
  `0x2ec72d0` -> `0x2eac9e0`: `BTreeMap` leaf `0xc0` B / internal `0x120` B with `u64` keys `+0x08`,
  `f64` values `+0x60`, `parent_idx` `+0xb8`, `len` `+0xba`, edges `+0xc0`, or `VecDeque` ring of
  16-B `(u64, f64)` rows preserving head-first order).
- **Rust addition (`src/info-api/src/response/extended.rs`).** `spot.rs` (`SpotStateReply`, pinned
  in `RE-012-node115-spot-state-json-schema`) stores those three maps in `BTreeMap<u64, String>` and
  cannot preserve unsorted `VecDeque` ring order. Added `SpotStateWireReply` and
  `spot_clearinghouse_state_wire_json` in `extended.rs` preserving caller `(u64, String)` order for
  both ring and tree shapes without modifying `spot.rs`.
- [Lines 249–254](replies.tsv#L249-L254) cover minimal empty state, all optional balance fields +
  `u64::MAX` token, `evmEscrows` + present-empty ring/tree maps (`[]`) + `\b`/`\f` escapes, wrapped
  unsorted `VecDeque` rings across all three maps, height-1 12/13-entry `BTreeMap`s, and
  `-0.0`/`2^70`/`NaN`/`±inf` floats.

### Arm 13, activeAssetData

Jump-table slot `0x6425cc` (discriminant `15 = 13 + 2`, request 12) jumps to arm `0x2f011d5`, which
copies the `0x68`-byte payload to the stack, calls constructor `0x2eff4f0..0x2eff89b` at `0x2f0121f`,
and drops the `coin` `String` inline at `0x2f01224..0x2f0123b`.

- **Layout (`0x2f13e00..0x2f13fab`).** Emits `user` (`+0x50`, `0x2ec45d0`), `coin` (`+0x00`),
  `leverage` (`+0x18`, `0x2ec2ac0` -> `0x2f061b0`), `maxTradeSzs` (`+0x28`, `[f64; 2]` via
  `0x2ebdee0`), `availableToTrade` (`+0x38`, `0x2ebdee0`), and `markPx` (`+0x48`).
- `ActiveAssetDataSnapshot::to_json` and `InfoApiServer::handle_post` matched `#115` cleanly with
  no Rust wire bug.
- [Lines 255–259](replies.tsv#L255-L259) cover default cross, isolated with negative `rawUsd`,
  `\b`/`\f`/UTF-8 `coin` with `u32::MAX` leverage and zero address, empty coin, and edge floats.

### Arm 15, vaultSummaries

Jump-table slot `0x6425d4` (discriminant `17 = 15 + 2`, request 14) jumps to arm `0x2f01059`, which
passes `payload+8` (`Vec<VaultSummary>`) to constructor `0x2ef7330..0x2ef76db` at `0x2f01063` and
drops it via `0x2f03ca0..0x2f03d7b` at `0x2f0106b` (`BTreeSet<[u8; 20]>` drop `0x2f0c9d0`).

- **Layout (`0x2eb9880..0x2eb999d` -> `0x2ed7b10..0x2ed7cd6`).** Walks `0x78`-B rows emitting
  `name` (`+0x20`), `vaultAddress` (`+0x48`), `leader` (`+0x5c`), `tvl` (`+0x38`), `isClosed`
  (`+0x70`), `relationship` (`+0x00` tag `0=normal`, `1=child`, `2=parent` + `BTreeSet<[u8; 20]>` at
  `+0x08` via `0x2ed9040` -> `0x2ec0590` -> `0x2ed8c30` -> `0x2ec9560` -> `0x2ed8660` ->
  `0x2ec1b70`), and `createTimeMillis` (`+0x40`).
- `write_vault_summaries` and `InfoApiServer::handle_post` matched `#115` cleanly with no Rust wire
  bug.
- [Lines 260–264](replies.tsv#L260-L264) cover `[]`, closed `normal` vault with `-0.0` `tvl` and
  `u64::MAX` timestamp, `child`/`parent` (empty and 4 sorted children), 12-child height-1 `SET20`
  parent with `\b`/`\f` name, and edge `tvl` floats.

### Arm 19, subAccounts

Jump-table slot `0x6425e4` (discriminant `21 = 19 + 2`, request 18) jumps to arm `0x2f013dd`, which
passes `payload+8` (`Option<Vec<SubAccount>>`) to constructor `0x2ef6040..0x2ef6422` at `0x2f013e7`
and drops it via `0x2f02540..0x2f0259e` at `0x2f013ef` (`0x2eeaa80` -> `0x2ee9c30`).

- **Layout (`0x2eb4bb0..0x2eb4ce3` -> `0x2f135d0..0x2f13743`).** `None` (`i64::MIN` cap word at
  `0x2ef608e`) writes literal `null` (`0x6c6c756e` at `0x2ef6097`). Each `0x158`-B row emits `name`
  (`+0xa8`), `subAccountUser` (`+0x130`), `master` (`+0x144`), nested arm-8 `clearinghouseState`
  (`+0xc0` via `0x2ec96e0` -> `0x2f13fb0`), and nested arm-9 `spotState` (`+0x00` via `0x2f16000` ->
  `0x2ebd2c0` -> `0x2f0eb30`).
- `sub_accounts_json` and `InfoApiServer::handle_post` matched `#115` cleanly with no Rust wire bug.
- [Lines 265–269](replies.tsv#L265-L269) cover `null`, `[]`, fresh sub-account, multi-row nesting
  populated positions + spot balances/escrows/maps, and `\b`/`\f` escapes + edge floats.

### Arm 20, subAccounts2

Jump-table slot `0x6425e8` (discriminant `22 = 20 + 2`, request 19) jumps to arm `0x2f01154`, which
passes `payload+8` (`Option<Vec<SubAccount2>>`) to constructor `0x2efac90..0x2efb072` at `0x2f0115e`
and drops it via `0x2f025a0..0x2f0266e` at `0x2f01166` (`BTreeMap` drop `0x2f0e030` -> `0x2f09600`,
ring drop `0x2ee1800`).

- **Layout (`0x2eb17e0..0x2eb1913` -> `0x2f13750..0x2f138e1`).** `None` (`i64::MIN` cap word at
  `0x2efacde`) writes literal `null` (`0x6c6c756e` at `0x2eface7`). Each `0x110`-B row emits `name`
  (`+0xa8`), `subAccountUser` (`+0xe0`), `master` (`+0xf4`), `dexToClearinghouseState` (`+0xc0`,
  `L1Map<String, ClearinghouseState>` via `0x2ec1920` -> `0x2eaefc0`: `BTreeMap` leaf `0x5e8` B /
  internal `0x648` B with 11 `0x70`-B values `+0x00`, parent `+0x4d0`, 11 `String` keys `+0x4d8`,
  `parent_idx` `+0x5e0`, `len` `+0x5e2`, edges `+0x5e8`, or `VecDeque` ring stride `0x88` B with
  `String` `+0x00` and `ClearinghouseState` `+0x18`), nested `spotState` (`+0x00`), and optional
  `abstraction` (`+0x108`: byte `0` omitted at `0x2f13851`, tags `1..=4` via `0x2ec3d60` ->
  `0x2ede720`).
- `sub_accounts2_json` and `InfoApiServer::handle_post` matched `#115` cleanly with no Rust wire bug.
- [Lines 270–275](replies.tsv#L270-L275) cover `null`, `[]`, empty-dex row with omitted `0`
  abstraction, all 5 abstraction tags with wrapped unsorted `VecDeque` ring, `\b`/`\f` dex names,
  and a 12-DEX height-1 `BTreeMap` nesting live positions.

### Arm 21, userFees

Jump-table slot `0x6425ec` (request 20) uses the selector's dataful niche rule: when the first word
at `reply+0` (`trial` tag `0` or `1`) is below 2, `sub $2` at `0x2f00c42` sets `CF=1`, so `cmovae`
at `0x2f00c4b` keeps `ecx = 0x15` (`21`). Arm `0x2f011a9` copies `0x120` bytes from **`reply+0`**
via `memcpy`, calls constructor `0x2ef9110..0x2ef94bb` at `0x2f011c3`, and drops the payload via
`0x2f02a40..0x2f02ab5` at `0x2f011cb`.

- **Layout (`0x2ed6f70..0x2ed7202`).** Emits all 12 top-level keys unconditionally: `dailyUserVlm`
  (`+0x40`, `0x2ec3ee0` -> `0x2ed7620` -> `0x2ec03f0` -> `0x2eac0b0` -> `0x2f018c0` -> `0x1628bc0`
  `NaiveDate`), `feeSchedule` (`0x2ebae50` -> `0x2ed7210`, with `tiers` `0x2ed6cd0` -> `vip`
  `0x2ed6b50` & `mm` `0x2ed6a30`, and `stakingDiscountTiers` `0x2ed6910`), five user rate fields,
  `trial` (`+0x00`, `null` or `0x2ed6df0`), `feeTrialEscrow` (`+0xf0`),
  `nextTrialAvailableTimestamp` (`+0x30`, `null` or `u64`), `stakingLink` (`+0x108`, tag `3 = null`
  or `0`/`1`/`2` via `0x2ed73c0`), and `activeStakingDiscount` (`+0xf8`, `0x2ed6910`).
- `UserFeesSnapshot::to_json` and `InfoApiServer::handle_post` matched `#115` cleanly with no Rust
  wire bug.
- [Lines 276–280](replies.tsv#L276-L280) cover minimal empty schedule (`trial: null`,
  `nextTrialAvailableTimestamp: null`, `stakingLink: null`), populated leap-day `dailyUserVlm` +
  VIP/MM/staking tiers + `requested` link, active `trial` (first word `1` at `reply+0`) with
  `u64::MAX` `nextTrialAvailableTimestamp` + `tradingUser` link, `stakingUser` link + extreme
  `NaiveDate`s (`-0001-12-31`, `1970-01-01`, `+10000-01-01`), and `-0.0`/`2^70`/`NaN`/`±inf` floats.

These are synthetic writer inputs; the live exchange queries that populate these seven replies
remain out of scope here.

### Arm 1, webData2

The arm passes the Box pointer to constructor `0x2efce50` at `0x2f010de`. Writer `0x2f13180`
(809 B) emits thirteen keys always and four conditionally; drop `0x2f03390` frees the `0x248`-B box.

- **Order.** `clearinghouseState`, `leadingVaults`, `totalVaultEquity`, `openOrders`,
  `agentAddress`, `agentValidUntil`, `cumLedger`, `meta`, `assetCtxs`, `serverTime`, `isVault`,
  `user`, `twapStates`, then `spotState`, `spotAssetCtxs`, `optOutOfSpotDusting`,
  `perpsAtOpenInterestCap` when present. Absent agent fields are written as `null`.
- **`spotState` presence (`0x2f133a7..0x2f133b1`).** Written only if `balances` or `evmEscrows` is
  non-empty. A set ratio, token map or portfolio-margin flag alone does not produce the key.
  `spotAssetCtxs` and `perpsAtOpenInterestCap` need a non-empty collection,
  `optOutOfSpotDusting` needs `true`.
- **`openOrders`** uses the `frontendOpenOrders` row (`0x2ebdc50` -> `0x2f15790`), not the short one.
- **`assetCtxs`** (`0x2f15fc0` -> `0x2eca1c0` -> `0x2ed7ce0`, `0x78` B): Options `premium` +0x00,
  `markPx` +0x10, `midPx` +0x20 and `impactPxs` +0x30 (pair writer `0x2f01e20`); f64 `funding` +0x48,
  `openInterest` +0x50, `prevDayPx` +0x58, `dayNtlVlm` +0x60, `oraclePx` +0x68, `dayBaseVlm` +0x70.
- **`spotAssetCtxs`** (`0x2f16040` -> `0x2ebb420` -> `0x2ed7f30`, `0x58` B): `midPx` Option +0x00,
  `coin` +0x10, then f64 `prevDayPx` +0x28, `dayNtlVlm` +0x30, `markPx` +0x38,
  `circulatingSupply` +0x40, `totalSupply` +0x48, `dayBaseVlm` +0x50.
- **`twapStates`** (`0x2f15e00` -> `0x2ebe9d0` -> `0x2eb29b0` -> `0x2ed8740`, `0x78` B): pairs of
  u64 id and state. The trigger tag at +0x30 is 0/1 for the `above` bool and 2 for `null`
  (`0x2ec33e0` -> `0x2ed89f0`).
- [Lines 281–288](replies.tsv#L281-L288) cover the smallest body, a fully populated one, the
  `spotState` presence rule and both `twapStates` containers.

### Arm 2, webData3

Constructor `0x2ef58e0` calls writer `0x2f134b0` (284 B), which writes `userState` (`0x2f12e00`) and
`perpDexStates` (row writer `0x2f13010`, row drop `0x2ee8150`).

- **`userState`.** `optOutOfSpotDusting` is skipped if false. `dexAbstractionEnabled` is skipped only
  for tag 2 (None), so `Some(false)` is written (`0x2f12f5a`). `abstraction` is skipped at 0
  (`0x2f12f75`) and otherwise uses the arm 20 names (`0x2f15ec0` -> `0x2ede720`).
- **DEX row.** `totalVaultEquity` comes first and is always written. `perpsAtOpenInterestCap` and
  then `leadingVaults` are each skipped if empty.
- [Lines 289–294](replies.tsv#L289-L294) cover empty and populated states, each optional field
  and rows with either, both or neither optional collection.

**Rust (`src/info-api/src/response/web_data.rs`).** The base had no writer for either reply. The new
`WebData2Reply` and `WebData3Reply` reproduce all fourteen bodies. The hl-node server still answers
both requests with the unsupported-state error: nothing here loads their backing state.

## Implementation and comparison

`src/info-api/tests/reply_bytes_115.rs` rebuilds each of the 293 inputs, writes it with the crate's
writer (`PerpDexStatusSnapshot`, `OutcomeDeployerLimitsSnapshot`, `UserRateLimitSnapshot`,
`DelegatorSummary`, `MarginTableSnapshot`, `deploy_auction_status_json`, `votes_json`, `multisig_signers_json`, `delegations_json`,
`user_vault_equities_json`, `perp_dex_limits_json`, `validator_l1_votes_json`, `UserRoleReply`,
`perps_at_open_interest_cap_json`, `perp_categories_json`, `max_market_order_ntls_rows_json`,
`approved_builders_response`, `borrow_lend_reserve_state_json`, `all_borrow_lend_reserve_states_json`,
`annotation_opt_json`, `open_orders_json`, `frontend_open_orders_json`, `exchange_status_json`,
`perp_dexs_json`, `outcome_meta_json`, `user_star_state_json`, `leading_vaults_json`,
`extra_agents_json`, `perp_meta_snapshot_json`, `all_perp_metas_json`, `SpotMetaSnapshot::to_json`,
`perp_concise_annotations_json`, `token_concise_annotations_json`, `clearinghouse_state_wire_json`,
`clearinghouse_state_json`, `spot_clearinghouse_state_wire_json`, `SpotStateReply::to_json`,
`ActiveAssetDataSnapshot::to_json`, `write_vault_summaries`, `sub_accounts_json`,
`sub_accounts2_json`, `UserFeesSnapshot::to_json`, `WebData2Reply::to_json`, `WebData3Reply::to_json`,
and the handler for
`spotDeployState`, `outcomeTemplates`, `aqav2InterestHistory`, `gossipPriorityAuctionStatus`,
`settledOutcome`, `settledQuestion`, `borrowLendUserState`, `allBorrowLendReserveStates` (tree
cases), `openOrders`, `frontendOpenOrders`, `exchangeStatus`, `perpDexs`, `outcomeMeta`,
`userStarState`, `leadingVaults`, `extraAgents` (representable calendar timestamps + `None`),
`meta`, `allPerpMetas`, `spotMeta` (both `includeDebugDetails: true` and default stripped),
`perpConciseAnnotations` (tree cases), `tokenConciseAnnotations` (tree cases),
`clearinghouseState` (non-flat cases), `spotClearinghouseState` (tree/empty-map cases),
`activeAssetData`, `vaultSummaries`, `subAccounts`, `subAccounts2`, `userFees`,
and the two abstraction replies).
`maxBuilderFee` is the decimal text the server writes. The test requires the
body to equal the #115 body byte for byte, plus status 200 and `application/json`. Additional tests
pin the backspace/form-feed escape, `settledOutcome`/`settledQuestion` boundary cases,
`borrowLendUserState`/`borrowLendReserveState`/`allBorrowLendReserveStates` edge cases,
`openOrders`/`frontendOpenOrders` edge cases, `exchangeStatus`/`perpDexs` edge cases,
`outcomeMeta`/`userStarState`/`leadingVaults`/`extraAgents` edge cases,
`meta`/`allPerpMetas`/`spotMeta`/`perpConciseAnnotations`/`tokenConciseAnnotations` edge cases, and
`clearinghouseState`/`spotClearinghouseState`/`activeAssetData`/`vaultSummaries`/`subAccounts`/
`subAccounts2`/`userFees` edge cases.

Controls:

- `verify.py --check` rejects 142 mutations over 293 cases. The 14 arm-1 and arm-2 controls change
  field offsets, presence tests, a None tag, a tree value slot and a key byte in the writers above;
  offline.log lists each with the number of replies it changes.
- Rust controls for arms 1 and 2: five source faults in `web_data.rs` (unconditional `spotState`,
  `spotState` tied to balances only, absent `dexAbstractionEnabled` written, an empty DEX-row
  `leadingVaults` written, absent TWAP trigger left out) each fail the reply test (offline.log).
- The 28 arm-8, arm-9, arm-13, arm-15, arm-19, arm-20 and arm-21 controls, with counts from the
  279-reply run, are:
  - arm 8 `marginSummary` key length `13 -> 12` at `0x2f13ff8` (11/279);
  - arm 8 `crossMaintenanceMarginUsed` key length `26 -> 25` at `0x2f14054` (11/279);
  - arm 8 `AssetPosition` `szi` key length `3 -> 2` at `0x2f06ba6` (8/279);
  - arm 8 `cumFunding.sinceChange` key length `11 -> 10` at `0x2f18377` (8/279);
  - arm 9 `portfolioMarginEnabled` key length `22 -> 21` at `0x2f0eb9d` (7/279);
  - arm 9 `Balance.spotHold` key length `8 -> 7` at `0x2f0ea05` (5/279);
  - arm 9 `EvmEscrow.token` key length `5 -> 4` at `0x2f0e7e1` (6/279);
  - arm 9 `tokenToAvailableAfterMaintenance` key length `32 -> 31` at `0x2f0ecbe` (6/279);
  - arm 9 `L1Map<u64, f64>` B-tree internal edge offset `0xc8 -> 0xc0` at `0x2ead0f5` (1/279);
  - arm 13 `maxTradeSzs` key length `11 -> 10` at `0x2f13ed1` (5/279);
  - arm 13 `availableToTrade` key length `16 -> 15` at `0x2f13efb` (5/279);
  - shared `Leverage::Isolated` `rawUsd` key length `6 -> 5` at `0x2f06265` (11/279);
  - arm 15 `vaultAddress` key length `12 -> 11` at `0x2ed7b86` (4/279);
  - arm 15 `createTimeMillis` key length `16 -> 15` at `0x2ed7c4c` (4/279);
  - arm 15 `VaultRelationship::Parent` `data` key length `4 -> 3` at `0x2ed8d7c` (2/279);
  - arm 15 `childAddresses` key length `14 -> 13` at `0x2ed869d` (2/279);
  - arm 19 `subAccounts` `null` literal `'n' -> 'x'` at `0x2ef6099` (1/279);
  - arm 19 `subAccountUser` key length `14 -> 13` at `0x2f1364c` (3/279);
  - arm 19 `clearinghouseState` key length `18 -> 17` at `0x2f136aa` (3/279);
  - arm 20 `subAccounts2` `null` literal `'n' -> 'x'` at `0x2eface9` (1/279);
  - arm 20 `dexToClearinghouseState` key length `23 -> 22` at `0x2f1382a` (4/279);
  - arm 20 `abstraction` skip byte `0 -> 1` at `0x2f13853` (2/279);
  - arm 20 `L1Map<String, ClearinghouseState>` B-tree internal edge offset `0x5f0 -> 0x5e8` at `0x2eaf5a8` (1/279);
  - selector `userFees` niche fallback index `0x15 -> 0x14` at `0x2f00c47` (5/279);
  - arm 21 `dailyUserVlm` key length `12 -> 11` at `0x2ed6fb8` (5/279);
  - arm 21 `nextTrialAvailableTimestamp` key length `27 -> 26` at `0x2ed714c` (5/279);
  - arm 21 `trial.perpCrossBaseRate` key length `17 -> 16` at `0x2ed6e34` (3/279);
  - arm 21 `StakingLinkStatus` shared address key (`stakingUser`/`tradingUser`) length `11 -> 10` at `0x2ed750a` (4/279).
  Sixteen separate scratch mutations in `src/info-api/src/response/{extended,vault_summaries}.rs`
  (filtering `szi == 0.0` in `clearinghouse_state_wire_json`, swapping `marginSummary`/
  `crossMarginSummary`, renaming `maxLeverage`, emitting `portfolioMarginEnabled:false`, emitting
  empty `evmEscrows`, sorting `VecDeque` ring pairs in `write_u64_str_pairs`, omitting present empty
  maps, omitting `rawUsd` in `ActiveLeverage::Isolated`, swapping `maxTradeSzs[0]/[1]`, omitting the
  `data` wrapper or reversing `childAddresses` in `VaultRelationship::Parent`, emitting `[]` for
  `sub_accounts_json(None)`, emitting `Default` abstraction or sorting `dexToClearinghouseState`
  rings in `sub_accounts2_json`, omitting `trial:null`, and emitting `stakingUser` instead of
  `tradingUser` for `StakingLinkStatus::StakingUser`) all failed `reply_bytes_115`; see
  [offline.log](offline.log).
- The previous 242-case run rejected 100 mutations. The twenty arm-3, arm-4, arm-5,
  arm-45 and arm-47 controls are:
  - arm 3/4 `universe` key length `8 -> 7` at `0x2f18957` (9/242, lines 216–222, 224 and 225);
  - arm 3/4 `marginTables` key length `12 -> 11` at `0x2f1898e` (7/242, lines 218–222, 224 and 225);
  - arm 3/4 `collateralToken` key length `15 -> 14` at `0x2f189b1` (9/242, lines 216–222, 224 and 225);
  - arm 3/4 `marginMode` `"noCross"` byte `'n' -> 'x'` at `0x6422e1` (3/242, lines 219–221);
  - arm 3/4 `marginMode` `"strictIsolated"` byte `'s' -> 'x'` at `0x6422e8` (3/242, lines 219, 220 and 225);
  - arm 3/4 `growthMode` `"enabled"` byte `'e' -> 'x'` at `0x6422cd` (4/242, lines 219–221 and 225);
  - arm 3/4 `growthMode` `"blocked"` byte `'b' -> 'x'` at `0x6422d4` (2/242, lines 219 and 220);
  - arm 3/4 `growthMode` skip tag `1 -> 0` at `0x2f18840` (7/242, lines 218–222, 224 and 225);
  - arm 3/4 `deployerFeeScale` key length `16 -> 15` at `0x2f19920` (5/242, lines 219–222 and 225);
  - shared `NaiveDateTime` `'T'` separator `'T' -> '_'` at `0x2f06ee5` (6/242, lines 219, 220, 222, 225, 228 and 229);
  - arm 3/4 `marginTables` B-tree internal edge offset `0x250 -> 0x248` at `0x2eb94e8` (1/242, line 221);
  - arm 4 `allPerpMetas` element stride `0x40 -> 0x00` at `0x2eb99f6` (1/242, line 225);
  - arm 5 `SpotMarket` `tokens` key length `6 -> 5` at `0x2f18fe8` (3/242, lines 227, 228 and 230);
  - arm 5 `evm_extra_wei_decimals` key length `22 -> 21` at `0x2ee3e6d` (2/242, lines 228 and 230);
  - arm 5 `deployerTradingFeeShare` key length `23 -> 22` at `0x2f18da0` (5/242, lines 227–231);
  - arm 5 `debugDetails` niche byte `2 -> 3` at `0x2f18de0` (4/242, lines 227, 228, 230 and 231);
  - arm 5 `deployTime` key length `10 -> 9` at `0x2f18eea` (2/242, lines 228 and 229);
  - arm 45/47 `ConciseAnnotation` `displayName` key length `11 -> 10` at `0x2f054d0` (7/242, lines 235–237 and 240–243);
  - arm 45 `perpConciseAnnotations` B-tree internal edge offset `0x438 -> 0x430` at `0x2eba345` (1/242, line 237);
  - arm 47 `tokenConciseAnnotations` B-tree internal edge offset `0x388 -> 0x380` at `0x2eb8a65` (1/242, line 243).
  Fifteen separate scratch mutations in `src/info-api/src/` (omitting `marginTables`, emitting
  `"marginMode":"normal"`, emitting `"growthMode":"disabled"`, using space instead of `'T'` in
  `WireDateTime::write_iso`, omitting `+` for `>9999` years, ignoring leap seconds, formatting
  `deployerFeeScale` with `Display`, escaping `\b` as `\u0008` in `handler::json_quote`, omitting
  `debugDetails`, swapping `deployer` and `deployTime`, omitting `fullName:null`, casting
  `evm_extra_wei_decimals` to `u8`, narrowing `token_concise_annotations_json` keys to `u32`,
  emitting empty `keywords` in `write_concise_json`, and emitting `displayName:null` in
  `write_concise_json`) all failed `reply_bytes_115`; see [offline.log](offline.log).
- The previous 214-case run rejected 80 mutations. The twelve arm-6, arm-54, arm-17
  and arm-18 controls are:
  - arm 6 `outcomes` key length `8 -> 7` at `0x2f16a66` (6/214, lines 198–203);
  - arm 6 `feeScale` key length `8 -> 7` at `0x2f16aec` (4/214, lines 199, 200, 202 and 203);
  - arm 6 `namedOutcomes` key length `13 -> 12` at `0x2f19960` (5/214, lines 199–203);
  - arm 6 `settledNamedOutcomes` key length `20 -> 19` at `0x2f165ae` (5/214, lines 199–203);
  - arm 6 `deactivated` key length `11 -> 10` at `0x2f16213` (3/214, lines 200, 202 and 203);
  - arm 6 `settleOutcome` byte `'s' -> 'x'` at `0x642155` (2/214, lines 199 and 201);
  - arm 54 `dexToState` key length `10 -> 9` at `0x2f1811d` (5/214, lines 204–208);
  - arm 54 `Option<UserStarDexState>` `null` literal `'n' -> 'x'` at `0x2eb643f` (4/214, lines
    205–208);
  - arm 54 `dexToState` B-tree internal edge offset `0x130 -> 0x128` at `0x2eb5e93` (1/214,
    line 207);
  - arm 17 `address` key length `7 -> 6` at `0x2ed8b58` (2/214, lines 210 and 211);
  - arm 18 `validUntil` key length `10 -> 9` at `0x2ed7804` (3/214, lines 213–215);
  - arm 18 `validUntil` `null` literal `'n' -> 'x'` at `0x2ec8818` (2/214, lines 213 and 215).
  Fourteen separate scratch mutations in `src/info-api/src/response/extended.rs` (bare-string
  `sideSpecs`, skipping `-0.0` in `write_outcome_fee`, omitting `namedOutcomes`, narrowing
  `outcomeMeta` question id to `u32`, reversing `write_u64_set`, emitting `"deactivated":false`,
  flat `subDeployers` address list, misspelling `settleOutcome`, emitting a default object instead
  of `null` in `user_star_state_json`, swapping `isReduceOnly` and
  `isBackstopLiquidatorDepositAllowed`, swapping `address` and `name` in `leading_vaults_json`,
  omitting `validUntil:null` in `extra_agents_json`, swapping `name` and `address` in
  `extra_agents_json`, and narrowing `validUntil` to `u32` in `extra_agents_json`) all failed
  `reply_bytes_115`; see [offline.log](offline.log).
- The previous 196-case run rejected 68 mutations. The ten arm-11 and arm-35
  controls are:
  - arm 11 `specialStatuses` key length `15 -> 14` at `0x2f06de4` (5/196, lines 184–188);
  - arm 11 `specialStatuses` `null` literal `'n' -> 'x'` at `0x2ebff7b` (1/196, line 184);
  - shared `Vec<String>` element pointer offset `+0x20 -> +0x08` at `0x2eca9d4` (6/196, lines
    104, 105, 109, 110, 187 and 188);
  - arm 35 outer `Option<PerpDex>` `null` literal `'n' -> 'x'` at `0x2eb4e66` (3/196, lines 190,
    191 and 197);
  - arm 35 `oracleUpdater` key length `13 -> 12` at `0x2f15287` (7/196, lines 191–197);
  - arm 35 `Option<[u8; 20]>` `null` literal `'n' -> 'x'` at `0x2ebbd4f` (4/196, lines 191, 194,
    196 and 197);
  - arm 35 `assetToFundingClamp` key length `19 -> 18` at `0x2f15381` (7/196, lines 191–197);
  - arm 35 `subDeployers` `"hip3Star"` byte `'h' -> 'x'` at `0x458d88` (4/196, lines 192, 193,
    195 and 197);
  - arm 35 `subDeployers` `"setFundingClamps"` byte `'s' -> 'x'` at `0x453c30` (2/196, lines 194
    and 195);
  - arm 35 `subDeployers` B-tree internal edge offset `0x120 -> 0x118` at `0x2eafe43` (1/196,
    line 194).
  Twelve separate scratch mutations in `src/info-api/src/response/extended.rs` (hardcoding
  `specialStatuses:null` in `write_exchange_status`, emitting `[]` when `specialStatuses` is
  `None`, skipping `None` entries in `perp_dexs_json`, omitting `fullName`, omitting
  `oracleUpdater:null`, omitting `feeRecipient:null`, swapping `oracleUpdater` and `feeRecipient`,
  emitting a plain string for `Hip3Star` variants, misspelling `setFundingClamps`, reversing
  address order in `write_addr_set`, `Display` formatting for `assetTo*` floats, and swapping
  `assetToFundingMultiplier` and `assetToFundingClamp`) all failed `reply_bytes_115`; see
  [offline.log](offline.log).
- The previous 182-case run rejected 58 mutations. The ten arm-10 and arm-12
  controls are:
  - arm 10 `origSz` key length `6 -> 5` at `0x2f144e5` (6/182, lines 170–175);
  - arm 10 `reduceOnly` offset `0x41 -> 0x40` at `0x2f144fa` (3/182, lines 172, 174 and 175);
  - arm 10 `cloid` tag offset `0x42 -> 0x41` at `0x2f143c0` (3/182, lines 171, 172 and 174);
  - shared order `side` `"A"` byte `'A' -> 'X'` at `0x6422f7` (11/182, lines 171–175 and 178–183);
  - shared order `cloid` hex byte length `16 -> 15` at `0x2ec848d` (10/182, lines 172–175 and 178–183);
  - arm 12 `triggerCondition` key length `16 -> 15` at `0x2f158d7` (7/182, lines 177–183);
  - arm 12 `children` stride `0xa8 -> 0x00` at `0x2ebdd44` (1/182, line 182);
  - arm 12 `tif` `null` literal `'n' -> 'x'` at `0x2ec7639` (4/182, lines 178 and 180–182);
  - arm 12 `LiquidationMarket` byte `'L' -> 'X'` at `0x6421a7` (2/182, lines 179 and 181);
  - arm 12 `cloid` `null` literal `'n' -> 'x'` at `0x2ec84c1` (6/182, lines 177 and 179–183).
  Twelve separate scratch mutations in `src/info-api/src/response/extended.rs` (emitting
  `"reduceOnly":false` in arm 10, omitting `origSz` in arm 10, emitting `"cloid":null` in arm 10,
  swapping `"B"`/`"A"` in `OrderSide`, uppercase or unpadded hex in `write_0x_cloid`, `Display`
  formatting for `limitPx` in arm 10, omitting `"reduceOnly":false` in arm 12, skipping
  `children` recursion in arm 12, omitting `"tif":null` in arm 12, misspelling
  `LiquidationMarket`, and omitting `"cloid":null` in arm 12) all failed `reply_bytes_115`; see
  [offline.log](offline.log).
- The previous 167-case run rejected 48 mutations. The ten arm-39 and arm-41
  controls are:
  - arm 39 `tokenToState` key length `12 -> 11` at `0x2f0fdd8` (8/167, lines 154–161);
  - arm 39 `health` `null` literal `'n' -> 'x'` at `0x2ebee59` (2/167, lines 154 and 161);
  - arm 39 `partialLiquidatable` byte `'p' -> 'x'` at `0x642170` (1/167, line 158);
  - arm 39 `Option<BorrowLendAmount>` `null` literal `'n' -> 'x'` at `0x2ebf04f` (4/167, lines 157, 158, 160 and 161);
  - arm 39 `supply` offset `0x18 -> 0x00` at `0x2f0f99f` (6/167, lines 156–161);
  - arm 39 `value` offset `0x08 -> 0x00` at `0x2f0fccf` (6/167, lines 156–161);
  - arm 39 `tokenToState` B-tree internal edge offset `0x280 -> 0x278` at `0x2eaeb38` (2/167, lines 160 and 161);
  - arm 41 `Option<BorrowLendReserveState>` `null` literal `'n' -> 'x'` at `0x2eb259f` (4/167, lines 165–168);
  - arm 41 `VecDeque` ring stride `0x68 -> 0x00` at `0x2eb263f` (1/167, line 166);
  - arm 41 B-tree internal edge offset `0x490 -> 0x488` at `0x2eb2738` (2/167, lines 167 and 168).
  Eleven separate scratch mutations in `src/info-api/src/response/extended.rs` (emitting zero
  `borrow` or `supply` objects when `None`, swapping `borrow`/`supply`, swapping `basis`/`value`,
  `Display` formatting for `BorrowLendAmount` or `healthFactor`, narrowing `tokenToState` keys to
  `u32`, misspelling `partialLiquidatable`, skipping `None` reserve entries, narrowing
  `allBorrowLendReserveStates` keys to `u32`, and reversing reserve row order) all failed
  `reply_bytes_115`; see [offline.log](offline.log).
- The previous 152-case run rejected 38 mutations. The ten arm-48 and arm-49
  controls are:
  - arm 48 `settledOutcome` outer `null` literal `'n' -> 'x'` at `0x2ef4df8` (1/152, line 139);
  - arm 48 `settleFraction` key length `14 -> 13` at `0x2f16798` (7/152, lines 140–146);
  - arm 48 `question` omission niche tag `2 -> 3` at `0x2f167d3`, forcing `question: None`
    through `0x2ec9fe0` to emit `,"question":null` (2/152, lines 141 and 145);
  - arm 48 `sideSpecs[1]` stride `0x18 -> 0x00` at `0x2f01c9f` (7/152, lines 140–146);
  - arm 48 `active` key byte `'a' -> 'x'` at `0x644474` (3/152, lines 140, 143 and 146);
  - arm 48 `settled` key byte `'s' -> 'x'` at `0x64447a` (2/152, lines 142 and 144);
  - arm 49 `settledQuestion` outer `null` literal `'n' -> 'x'` at `0x2ef7e49` (1/152, line 147);
  - arm 49 `fallbackOutcome` key length `15 -> 14` at `0x2f1694d` (6/152, lines 148–153);
  - arm 49 `namedOutcomes` key length `13 -> 12` at `0x2f16973` (6/152, lines 148–153);
  - arm 49 `namedOutcomes` B-tree internal edge offset `0x70 -> 0x68` at `0x2ec61a4`
    (2/152, lines 152 and 153).
  Ten separate scratch mutations in `src/info-api/src/response/extended.rs` (emitting
  `"question":null` when `None`, bare-string `sideSpecs`, swapped `sideSpecs`, bare `u64`
  question id, `active` tag for `Settled`, skipping `-0.0` `deployerFeeScale`, `Display`
  formatting for `settleFraction`, narrowing `settledQuestion.question` to `u32`, reversing
  `namedOutcomes`, and omitting empty `namedOutcomes`) all failed `reply_bytes_115`; see
  [offline.log](offline.log).
- The previous 137-case run rejected 28 mutations. The five arm-51 controls
  are: shortening the outer `None` `"null"` copy length `4 -> 3` at `0x2f0040f` (1/137,
  line 131), corrupting the first-slot `null` byte `'n' -> 'x'` at `0x2eac87d` (2/137,
  lines 133 and 136), replacing IPv4 dot prefill byte 1 `'.' -> ':'` at `0x2ede2d2`
  (2/137, lines 134 and 136), lowering the `0x2ede5f0` single-digit octet upper bound
  `9 -> 8` at `0x2ede654` (1/137, line 136 `1.9.10.99` -> `1.09.10.99`), and
  zeroing the auction vector stride `0x38 -> 0x00` at `0x2eba7f6` (1/137, line 138).
  Seven separate scratch mutations in `src/info-api/src/response/extended.rs` (absent
  `[[],[]]`, 0x-hex IPv4, unquoted IPv4, colon-separated IPv4, skipped `None` slots,
  reversed slots, reversed auctions) all failed `reply_bytes_115`; see
  [offline.log](offline.log).
- The previous 129-case run rejected 23 mutations. Replacing the first
  date separator at `0x1628d0a` and moving the rate load from +8 to +16 at
  `0x2f141b7` each change precisely the five populated histories. The Rust
  controls in [offline.log](offline.log) check the old number, unquoted
  dates, a wrong separator, missing versus empty, sorting and field swaps.
- The previous run rejected all 21 mutations over 121 cases. Shortening
  each of the four collection keys changes all four replies with token rows.
  Moving the spots read from +48 to +120 at `0x2f06050` changes the three
  replies with populated vectors. In a scratch Rust build the test caught a
  renamed key for empty spots, narrowed token ID, reordered spots, discarded
  user balances, quoted token index and discarded blacklist.
- The prior run repeated 115 cases with 16 separate mutations. All 16 changed
  replies. Shortening the ID key at `0x2ee2684` changed all five nonempty template
  replies. Changing `parent` at `0x642396` and shortening `shortString` at `0x2ee2da6`
  changed two each. The shared `keywords` mutation now changes nine replies.
- The Rust test also failed for five separate writer changes in a scratch copy.
  They removed the ID quotes, omitted the empty array, reversed the side names,
  changed the case of `uDecimal` or sorted the ring. See [offline.log](offline.log).
- Earlier runs recorded the following results. The selector bias
  `subq $2 -> $3` (59/64 change), margin-table key length `0xb -> 0xa` at `0x2f13bd4` (5/64), the
  f64 trim byte `'0' -> '1'` at `0x44a6225` (31/64), serde_json `ESCAPE[0x08]` `b -> u` (3/64),
  coinToOiCap key length `0xb -> 0xa` at `0x2f154d2` (6/64), the tree value slot
  `0x110 -> 0x118` at `0x2eb3c60` (3/64, exactly the three non-empty trees), quorumReached key
  length `0xd -> 0xc` at `0x2ed64fb` (5/64, every non-empty validatorL1Votes reply) and the action
  key letter `Q -> X` at `0x6423e2` (1/64, the one reply with Q rows). 8/8 rejected.
  The eleven-control run on 95 replies: the counts above for the first eight (the selector bias now
  90/95, f64 trim 33/95, `ESCAPE[0x08]` 5/95), the role `data` key `d -> x` at `0x45a158`
  (2/95, the agent and sub-account rows), the text `portfolioMargin` `p -> q` at `0x6420cb`
  (1/95) and the row f64 displacement `+8 -> +0` of `lea 0x8(%r14)` at `0x2eb1a17` (1/95: it
  changes the first row of the four-row reply; the loop body has its own copy, and the other
  reply's first row prints `0.0` either way). 11/11 rejected. The thirteen-control run on 109
  replies adds the annotation key `keywords` `k -> x` at `0x459368` (4/109) and the reserve key
  `totalBorrowed` `t -> x` at `0x643e37` (3/109); 13/13 rejected (offline.log).
- Rust control: `UserRoleReply::Agent` written without its data object fails on the agent row;
  a `Vec<String>` for perpsAtOpenInterestCap does not compile against the set writer; the
  annotation writer emitting `keywords` for an empty Vec fails (offline.log).
- Rust control: `validator_l1_votes_json` writing `[]` for absent voters fails the test on the
  first reply with `votes: null` (offline.log).
- With the two new escape arms removed from `extended.rs`, both Rust tests fail on the marginTable
  row (`\u0008\u000c` against `\b\f`); see `offline.log`.

## Results and limitations

- All 293 reply bodies across all 55 selector arms match the Rust test, including eight
  `webData2` and six `webData3` cases, and
  the five `clearinghouseState`, six `spotClearinghouseState`, five `activeAssetData`,
  five `vaultSummaries`, five `subAccounts`, six `subAccounts2` and five `userFees`
  cases. This comparison uses exact bytes without masks.
- Not covered: the request
  handler `0x2e3ed10`, the service body `0x29738e0` and the state queries that produce a reply, so
  the server's own choice of values (for example the empty margin-table description) is not tested
  here. Reply names are those of the selector packet and are inferred.
- No gate change requested; `behavior` stays as recorded, `identity` false.

Next question: the state queries that fill `webData2` and `webData3`. The `O` action of
`validatorL1Votes` is covered by
[RE-015-i3921-validator-l1-vote-outcome-115](../RE-015-i3921-validator-l1-vote-outcome-115/).
