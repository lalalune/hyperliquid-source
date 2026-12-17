# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T09:12:27Z`
- **Audited `origin/main` revision:** [`ad2cc2000`](https://github.com/lalalune/hyperliquid-source/commit/ad2cc20005e05448e36f979d6d62fc0c96c0ee73)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+3,276 commits since baseline; 294 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; 23/23 components offline-reproducible)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **39,588,026 / 83,719,936 (47.28626%)** | +9,385,560 B | 96,001 relocation-qualified windows (+17,529) |
| Target `.text` bytes raw-equal | **38,595,318 / 83,719,936 (46.10051%)** | +8,858,685 B | 67,408/96,001 raw-equal windows (+8,202) |
| Whole-ELF bytes compared / raw-equal | **37.38386% / 36.44643%** | +9,385,560 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **6,645,255 / 83,719,936 (7.93748%)** | +4,787,646 B | 12,566 windows (+7,239); 3,653 raw-equal (+2,965) |
| First-party `.text` bytes raw-equal | **6,260,202 / 83,719,936 (7.47755%)** | +4,513,768 B | `progress.json` bodies: 3102 raw-equal (+3,090) / 7094 normalized-only |
| Indexed unwind starts matched | **95,988 / 135,313 (70.93775%)** | +17,529 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **12** | -20 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 1** | PRs -56 | 4 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,958,998 | 1,855,852 (94.73%) | 176/2301 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 38,090 | 37,160 (97.56%) | 84/171 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 49,323 | 45,737 (92.73%) | 64/114 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 56,781 | 54,742 (96.41%) | 86/131 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 183,565 | 173,161 (94.33%) | 116/581 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 53,730 | 50,687 (94.34%) | 108/283 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 661,795 | 616,065 (93.09%) | 475/1828 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,188,697 | 1,092,961 (91.95%) | 450/2402 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 215,697 | 210,098 (97.40%) | 34/276 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 112,995 | 105,929 (93.75%) | 191/423 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 138,581 | 130,136 (93.91%) | 168/493 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 141,558 | 136,279 (96.27%) | 360/621 | 360/210 | 2 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 121,979 | 113,533 (93.08%) | 111/417 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 54,101 | 49,445 (91.39%) | 77/176 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 65,479 | 63,059 (96.30%) | 126/181 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 103,224 | 100,950 (97.80%) | 158/227 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 455,470 | 430,424 (94.50%) | 148/256 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 609,314 | 583,359 (95.74%) | 376/523 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 216,043 | 206,651 (95.65%) | 190/426 | 10/365 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 29,866 | 28,464 (95.31%) | 49/119 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 90,609 | 85,576 (94.45%) | 65/336 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 64,707 | 55,894 (86.38%) | 15/220 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,653 | 34,040 (98.23%) | 26/61 | 25/34 | 0 |

## GitHub PRs merged in the last hour (4)

- `#11217` (2026-12-17T08:42:09Z): fix(block-builder): refuse a missing value_delta before appending a partial entry
- `#11214` (2026-12-17T08:54:50Z): RE-001 #3906 integrate the node #115 worker monitors, exit watcher and production launcher
- `#11212` (2026-12-17T08:42:05Z): fix(writebatch-ops): refuse truncated records and ignore delete value slot
- `#11149` (2026-12-17T08:58:12Z): Node #115: collect Rust reconstruction and offline comparison evidence

## Recent commits on `origin/main`

- `ad2cc20005 foundation: register 30 more upper-half masked-twin FDE windows, upper-twins-8 (#3929)`
- `7ab6182f53 Merge remote-tracking branch 'origin/main' into fix/11149-followup`
- `7a2bc146e5 vaults: serde_json serialize_entry<str,i64> masked twin 0x159c8b0 matches (396 B, relocation-qualified, foundation/serde_json) (#3925)`
- `cd2b15690d vaults: serde_json serialize_entry<str,u64> call target of vaults serializers matches 2 FDEs (792 B, relocation-qualified, foundation/serde_json) (#3925)`
- `ad1c6e1c3c RE-010 #3924: Run #115 0x2c28f20 normalTpsl from the arm entry: a failed parent placement (jne 0x2c2b007 / 0x2c2b36c) is the only item and places no child; groups without a first order give word 0x6e`
- `bf3d42974e consensus: nested async fn future drop glue 0x5a48650 matches relocation-qualified, 115 B newly registered (#3926)`
- `1104116492 RE-009: #115 lt_hashes.json that is a directory is rebuilt, as after 0x422e76e's is_file gate; load_or_rebuild test`
- `ba1c55a060 RE-002 #3929 #115 RR-03: vendor all 4 PR #11149 offline locks (node115-base, dex-registry, info-api, l1-shared)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `ad2cc2000`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
