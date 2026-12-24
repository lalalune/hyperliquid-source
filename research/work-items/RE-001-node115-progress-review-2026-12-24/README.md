# RE-001 · Node #115 hourly swarm progress review (2026-12-24)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-24T12:28:10Z`
- **Audited `origin/main` revision:** [`4e39d6fde`](https://github.com/lalalune/hyperliquid-source/commit/4e39d6fdecc9d927798e7ec61c312220615cbca6)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+32,421 commits since baseline; 639 commits in the last hour)
- **Active worker fleet:** Dec 24 launch: 16/16 32GB Boat boxes LIVE & health=ok (32/32 Boat tmux claude workers LIVE: fleet-core, fleet-trading, fleet-delivery, fleet-chain all 8/8 LIVE; Claude max_20x synced across 16/16); [WALLET_DEPLETED] Boat team wallet hit $-0.29 at 12:24Z (16/16 still LIVE in grace window, TTLs +24h, boat-infra polling every 10m)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **64/102 (62.75%, ≈63%)** | +54 | 23 build + 18 mapping + 18 behavior + 2 identity gates + 3/9 delivery (RR-05, RR-06, RR-07; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **71/92 (77.17%)** | +2 | 23/23 mapped, 23/23 built, 23/23 behavior, 2/23 identity; 2/23 complete components |
| Target `.text` bytes compared | **75,879,908 / 83,719,936 (90.63541%)** | +45,677,442 B | 132,701 relocation-qualified windows (+54,229) |
| Target `.text` bytes raw-equal | **72,582,359 / 83,719,936 (86.69663%)** | +42,845,726 B | 70,770/132,701 raw-equal windows (+11,564) |
| Whole-ELF bytes compared / raw-equal | **88,283,281 (83.36788%) / 84,985,732 (80.25393%)** | +58,080,815 B | `.text` + 12,403,373 B data (67,998 data windows) out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **23,237,918 / 83,719,936 (27.75673%)** | +21,380,309 B | 25,085 windows (+19,758); 5,180 raw-equal (+4,492) |
| First-party `.text` bytes raw-equal | **21,895,653 / 83,719,936 (26.15345%)** | +20,149,219 B | `progress.json` bodies: 4585 raw-equal (+4,573) / 17150 normalized-only |
| Indexed unwind starts matched | **132,683 / 135,313 (98.05636%)** | +54,224 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **98** | +66 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **55 / 156** | PRs +99 | 29 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 4,677,897 | 4,396,204 (93.98%) | 259/6401 | 281/5454 | 14 |
| `serialization` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 101,429 | 101,429 (100.00%) | 192/192 | 192/0 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 103,072 | 95,774 (92.92%) | 41/131 | 41/85 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 140,660 | 132,761 (94.38%) | 86/241 | 86/146 | 5 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 328,982 | 302,508 (91.95%) | 180/729 | 180/535 | 2 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 515,562 | 479,917 (93.09%) | 198/772 | 194/499 | 3 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,043,868 | 987,096 (94.56%) | 532/2366 | 502/1566 | 1 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,689,696 | 4,336,453 (92.47%) | 999/4599 | 999/3591 | 1 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 703,437 | 683,599 (97.18%) | 37/704 | 37/666 | 1 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,930,632 | 1,833,488 (94.97%) | 282/1138 | 222/354 | 4 |
| `orderbook` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 2,025,020 | 1,952,152 (96.40%) | 715/1612 | 224/663 | 17 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 733,565 | 688,817 (93.90%) | 350/949 | 364/404 | 18 |
| `assets` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,014,897 | 949,003 (93.51%) | 132/980 | 112/466 | 13 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 435,432 | 406,782 (93.42%) | 77/416 | 77/339 | 4 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 335,837 | 331,222 (98.63%) | 187/221 | 185/34 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 379,333 | 360,942 (95.15%) | 135/355 | 129/204 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,015,760 | 957,138 (94.23%) | 166/596 | 160/215 | 6 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 965,268 | 923,464 (95.67%) | 252/694 | 252/431 | 7 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 704,448 | 663,025 (94.12%) | 145/581 | 145/436 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 837,965 | 793,803 (94.73%) | 51/578 | 43/420 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 324,107 | 305,212 (94.17%) | 113/613 | 109/480 | 1 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 192,319 | 176,538 (91.79%) | 13/169 | 13/156 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 38,732 | 38,326 (98.95%) | 38/48 | 38/6 | 0 |

## GitHub PRs merged in the last hour (29)

- `#18887` (2026-12-24T12:24:57Z): fix(statistics): convert sum and count to double before average division
- `#18864` (2026-12-24T12:18:32Z): fix(re-001): refuse a nested shard list in a byte-window shard instead of dropping its windows
- `#18820` (2026-12-24T12:18:33Z): fix(re-001): refuse a mapped/owned inventory packet for an unknown component instead of dropping its denominator
- `#18811` (2026-12-24T11:27:41Z): fix(bridge): matures_at must correct its year estimate downward for negative years
- `#18805` (2026-12-24T12:18:33Z): fix(evm-rpc): stored blobGasPrice must not reach receipt replies (#18797)
- `#18780` (2026-12-24T05:20:21Z): Enforce the 50-open-PR limit for all outside contributors
- `#18779` (2026-12-24T12:18:32Z): evm-rpc: eth_sendRawTransaction with params:null must carry the same "No more params" data as missing params
- `#18774` (2026-12-24T11:31:00Z): hyperliquidity_seed_115: refuse tampered level-limit/band/message/entry constants
- `#18759` (2026-12-24T12:18:32Z): evm-rpc: accept named (object) params in eth_getBlockByNumber/eth_getBlockByHash
- `#18757` (2026-12-24T12:18:32Z): evm-rpc: eth_feeHistory rewards must use dynamic-fee caps, not the legacy gas_price field

## Recent commits on `origin/main`

- `4e39d6fdec RE-001 #3929: merge regenerated #115 catalogue`
- `29e2dbe7a5 Merge node #115 work from the Claude swarm`
- `dfdd7ab980 Merge node #115 work from storage-lead: storage: three .rodata jump tables of storage windows equal their compiled consumers, 244`
- `ef9aadd44e Merge node #115 work from the Claude swarm`
- `4bf7f56954 Merge node #115 work from vendored-crates-p18: evm: pretty JSON SignedAuthorizationWire writer 0x44f2b90 matches #115 FDE outside relocat`
- `8393bb1346 RE-001 #3929: regenerate #115 catalogue on current main (make catalogue)`
- `715cf532a4 Merge node #115 work from the Claude swarm`
- `8ca016e60e Merge node #115 work from l1-shared-lead`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `4e39d6fde`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
