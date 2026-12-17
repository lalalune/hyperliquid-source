# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T14:12:43Z`
- **Audited `origin/main` revision:** [`3816897f3`](https://github.com/lalalune/hyperliquid-source/commit/3816897f3b6b28aefce2d4c5f4249bc71afb04c3)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,342 commits since baseline; 173 commits in the last hour)
- **Active worker fleet:** 32/32 claude workers LIVE across 16x32GB Boat boxes (4 fleets x 8 slots: fleet-core, fleet-trading, fleet-chain, fleet-delivery; 0 auth errors/crashes; TTLs to 2026-12-18T12:18Z; 81-195 GB free disk across all 16 boxes); +6 honest milestones verified in Hour 12 (bridge, assets, orderbook, serialization, transport built + constants behavior = FIRST 3/4 -> 23/102!); shattered 58.9%+ .text, 56.9%+ raw-equal & >105K unwind starts

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **23/102 (22.55%, ≈23%)** | +13 | 21 build + 1 mapping + 1 behavior gates supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **49,309,023 / 83,719,936 (58.89759%)** | +19,106,557 B | 105,254 relocation-qualified windows (+26,782) |
| Target `.text` bytes raw-equal | **47,671,200 / 83,719,936 (56.94128%)** | +17,934,567 B | 68,266/105,254 raw-equal windows (+9,060) |
| Whole-ELF bytes compared / raw-equal | **46.56362% / 45.01698%** | +19,106,557 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **10,136,080 / 83,719,936 (12.10713%)** | +8,278,471 B | 14,657 windows (+9,330); 4,130 raw-equal (+3,442) |
| First-party `.text` bytes raw-equal | **9,599,045 / 83,719,936 (11.46566%)** | +7,852,611 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7063 normalized-only |
| Indexed unwind starts matched | **105,241 / 135,313 (77.77597%)** | +26,782 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **18** | -14 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 5** | PRs -52 | 2 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 4,517,984 | 4,265,522 (94.41%) | 276/4197 | 172/1353 | 0 |
| `serialization` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 44,085 | 43,350 (98.33%) | 91/151 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 50,599 | 48,008 (94.88%) | 64/113 | 54/37 | 0 |
| `transport` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 69,463 | 67,076 (96.56%) | 86/147 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 208,526 | 197,854 (94.88%) | 183/623 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 124,144 | 118,503 (95.46%) | 160/447 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 632,345 | 603,018 (95.36%) | 499/1748 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,592,816 | 1,468,609 (92.20%) | 532/2406 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 276,766 | 271,700 (98.17%) | 48/410 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 116,050 | 109,527 (94.38%) | 212/383 | 133/187 | 0 |
| `orderbook` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 166,110 | 156,330 (94.11%) | 226/498 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 163,016 | 157,587 (96.67%) | 363/602 | 360/210 | 9 |
| `assets` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 108,476 | 100,710 (92.84%) | 111/364 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 75,311 | 69,207 (91.89%) | 77/213 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 73,209 | 70,025 (95.65%) | 126/198 | 126/26 | 0 |
| `bridge` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 139,743 | 137,337 (98.28%) | 164/258 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 463,791 | 446,000 (96.16%) | 148/269 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 629,425 | 615,512 (97.79%) | 384/530 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 410,078 | 388,839 (94.82%) | 190/457 | 10/365 | 0 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 38,540 | 36,769 (95.40%) | 50/130 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 157,045 | 151,730 (96.62%) | 78/416 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 42,186 | 39,718 (94.15%) | 19/50 | 6/41 | 0 |
| `constants` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/3 | 0 |

## GitHub PRs merged in the last hour (2)

- `#11267` (2026-12-17T13:37:46Z): fix(byte-window-overlaps): read the shards the index lists, not the shard directory
- `#11266` (2026-12-17T13:55:29Z): fix(register-census-delta): restore sharded-prefix replacement and delta overlap refusal
- `#11261` (2026-12-17T13:01:46Z): fix(flag-drain-wait): read the watched field as a null qword, not only None, in the 0x5d51ab0 model
- `#11260` (2026-12-17T13:12:11Z): fix(byte-window-overlaps): malformed window range is an error, not a clean report
- `#11254` (2026-12-17T12:43:05Z): RE-002 #3929: withdraw #11234 placed credit and recover 19 unplaced Hyper bodies
- `#11252` (2026-12-17T12:18:19Z): fix(vaults-registry): refuse duplicate window ids instead of appending or collapsing them
- `#11247` (2026-12-17T11:20:42Z): RE-001 #3929: preserve short heap strings and reset the append source on node #115
- `#11244` (2026-12-17T10:30:21Z): fix(optiontypeinfo-type2122-arm): parse map values with the shared 0x60c1190 model instead of refusing whitespace and nested braces
- `#11242` (2026-12-17T10:30:18Z): fix(byte-window-overlaps): unreadable registry or unknown revision is not a clean report
- `#11241` (2026-12-17T10:22:53Z): fix(register-census-delta): replace sharded prefix rows and refuse overlapping delta windows

## Recent commits on `origin/main`

- `3816897f3b orderbook: 0x2c3cf30 extra Result drop users leave the near miss at 86 lines (3 negative spellings, no window) (#3915)`
- `08a4c22a4e consensus: match drop_in_place<Links> 0x5a3aaf0 (240 B, relocation-qualified, 200/200 non-relocation bytes) (#3926)`
- `37df132026 Merge remote-tracking branch 'origin/main' into HEAD`
- `2e1af13293 action-dispatch: EVM key selector 0x23992e0 partial, narrows to 99/109 and localizes residue to two IR orderings (#3924)`
- `6b74576d25 orderbook: match three-list sweep 0x366ce20 (990 B, RE-006 extension, caller of sweep 0x3d987f0) (#3915)`
- `eeb05f6fe7 constants: scratch_name_pair 0x1568d80 unwind matches (CFA equal); out-of-CGU unwind now 31 of 35 windows, 34/35 with codec-unwind (partial) (#3909)`
- `6e8e164aa3 Merge remote-tracking branch 'origin/main'`
- `0c11069eb6 foundation: global L1Map<([u8; 32], u64, u64), 64-byte nested-map value>::entry 0x2db6ba0, 1183 B relocation-qualified, 1 new window (#3906)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `3816897f3`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
