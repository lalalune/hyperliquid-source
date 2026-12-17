# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T03:19:20Z`
- **Audited `origin/main` revision:** [`1f37c3a68`](https://github.com/lalalune/hyperliquid-source/commit/1f37c3a6894c1593944ac40ff9a5e78a8524e733)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+710 commits since baseline; 701 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active across 16x32GB Boat xlarge boxes (16 codex + 16 claude, 4 fleets)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **10/102 (9.80%, ≈10%)** | +0 | 9 build + 1 mapping gates supported by independent review; 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **30,222,311 / 83,719,936 (36.09930%)** | +19,845 B | 78,904 relocation-qualified windows (+432) |
| Target `.text` bytes raw-equal | **29,758,641 / 83,719,936 (35.54547%)** | +22,008 B | 60,084/78,904 raw-equal windows (+878) |
| Whole-ELF bytes compared / raw-equal | **28.53961% / 28.10175%** | +19,845 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **1,864,850 / 83,719,936 (2.22749%)** | +7,241 B | 5,339 windows (+12); 692 raw-equal (+4) |
| First-party `.text` bytes raw-equal | **1,753,305 / 83,719,936 (2.09425%)** | +6,871 B | `progress.json` bodies: 36 raw-equal (+24) / 4463 normalized-only |
| Indexed unwind starts matched | **78,891 / 135,313 (58.30260%)** | +432 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **32** | +0 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 4 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 417,728 | 407,587 (97.57%) | 155/712 | 2/278 | 3 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 14,164 | 13,034 (92.02%) | 5/61 | 5/54 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 24,575 | 21,981 (89.44%) | 3/69 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 21,869 | 19,367 (88.56%) | 2/74 | 0/44 | 18 |
| `consensus` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 94,166 | 84,820 (90.07%) | 0/264 | 0/249 | 4 |
| `node-runtime` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 23,255 | 20,247 (87.07%) | 2/111 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 36,486 | 31,863 (87.33%) | 0/139 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 225,532 | 215,316 (95.47%) | 1/668 | 0/643 | 1 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 169,107 | 160,572 (94.95%) | 0/173 | 0/53 | 4 |
| `exchange` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 55,010 | 50,345 (91.52%) | 127/283 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 111,830 | 100,047 (89.46%) | 0/421 | 0/416 | 0 |
| `risk` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 113,262 | 103,040 (90.97%) | 0/513 | 0/508 | 0 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 53,119 | 48,128 (90.60%) | 3/249 | 3/232 | 0 |
| `fees` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 35,138 | 32,069 (91.27%) | 73/149 | 0/149 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 27,806 | 27,063 (97.33%) | 109/129 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 45,628 | 44,598 (97.74%) | 121/139 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 38,693 | 35,044 (90.57%) | 0/154 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 124,790 | 118,029 (94.58%) | 24/417 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 129,284 | 120,618 (93.30%) | 0/292 | 0/289 | 0 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 12,166 | 10,678 (87.77%) | 2/79 | 2/77 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 45,593 | 44,825 (98.32%) | 41/168 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 12,804 | 11,770 (91.92%) | 0/22 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 32,845 | 32,264 (98.23%) | 24/53 | 24/29 | 0 |

## GitHub PRs merged in the last hour (4)

- `#11120` (2026-12-17T02:46:18Z): Codex/3906 nested blocking captures
- `#11119` (2026-12-17T02:46:18Z): Merge current main and retain the identical upstream writer-delay cap…
- `#11118` (2026-12-17T03:05:19Z): RE-002: place 873 complete Rust dependency functions against node #115
- `#11116` (2026-12-17T02:26:50Z): Trace node #115 ReFitLevel through all 22 direct level-selection transfers

## Recent commits on `origin/main`

- `1f37c3a68 RE-010 #3920 #115 DEX registry: resolve owned coin through HIP-3 resume and verify PDI reselection`
- `e1908396a RE-001 #115 function map: FDE residual ledger against registered byte windows (#3929)`
- `7866cffb9 Add MIT license metadata to 11 first-party node #115 crates (batch 4/6)`
- `e93cea888 RE-009 #3923 #115 ABCI decode checkpoint container counts and first read errors`
- `9b46bdb39 RE-012 #115 Info API #3921 collect grouped position separators from the response tier tree`
- `01d45f6c3 RE-006 #115 orderbook resolve DEX rows and enforce pre-scale identity and asset failures (#3915)`
- `5e918161e RE-005 #115 action-wire: preserve createVault span order and optional fee in delayed actions`
- `8f81c1dfe RE-005 #115 bridge #3917 follow both nested withdrawal tree searches after removal`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `1f37c3a68`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
