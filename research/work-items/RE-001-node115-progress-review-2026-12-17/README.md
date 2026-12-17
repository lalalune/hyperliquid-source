# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T12:13:36Z`
- **Audited `origin/main` revision:** [`013162567`](https://github.com/lalalune/hyperliquid-source/commit/013162567185ea0c6ad3d5f5260b1d9706acf383)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+3,950 commits since baseline; 185 commits in the last hour)
- **Active worker fleet:** 32/32 claude workers LIVE across 16x32GB Boat boxes (4 fleets x 8 slots: fleet-core, fleet-trading, fleet-chain, fleet-delivery; 0 auth errors/crashes; 77-191 GB free disk across all 16 boxes); shattered 100K unwind starts (>75% of binary), 54.7%+ .text & 53%+ raw-equal; constants #257 Step A (a62bfb6940) & RR-05 license notices (83d800490d, 093c30d1c6) landed

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **45,828,612 / 83,719,936 (54.74038%)** | +15,626,146 B | 101,736 relocation-qualified windows (+23,264) |
| Target `.text` bytes raw-equal | **44,366,943 / 83,719,936 (52.99448%)** | +14,630,310 B | 68,256/101,736 raw-equal windows (+9,050) |
| Whole-ELF bytes compared / raw-equal | **43.27699% / 41.89670%** | +15,626,146 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **8,204,767 / 83,719,936 (9.80025%)** | +6,347,158 B | 12,821 windows (+7,494); 3,848 raw-equal (+3,160) |
| First-party `.text` bytes raw-equal | **7,708,919 / 83,719,936 (9.20798%)** | +5,962,485 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7063 normalized-only |
| Indexed unwind starts matched | **101,723 / 135,313 (75.17607%)** | +23,264 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **18** | -14 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 1 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 3,213,508 | 3,038,584 (94.56%) | 245/3255 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 41,699 | 41,030 (98.40%) | 91/146 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 49,649 | 47,193 (95.05%) | 64/112 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 61,529 | 59,551 (96.79%) | 86/137 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 190,716 | 179,969 (94.36%) | 117/587 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 88,936 | 84,388 (94.89%) | 139/374 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 595,627 | 553,465 (92.92%) | 475/1649 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,337,404 | 1,206,177 (90.19%) | 468/1950 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 246,038 | 239,173 (97.21%) | 29/353 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 115,648 | 108,383 (93.72%) | 194/394 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 144,563 | 136,187 (94.21%) | 224/476 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 159,072 | 152,881 (96.11%) | 362/596 | 360/210 | 8 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 133,486 | 123,937 (92.85%) | 111/391 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 64,509 | 58,954 (91.39%) | 77/194 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 65,479 | 63,059 (96.30%) | 126/181 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 107,597 | 104,959 (97.55%) | 158/232 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 462,299 | 436,718 (94.47%) | 148/266 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 610,687 | 584,683 (95.74%) | 376/521 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 309,182 | 294,751 (95.33%) | 190/427 | 10/365 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 37,909 | 35,854 (94.58%) | 49/129 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 95,081 | 89,602 (94.24%) | 65/356 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 40,577 | 35,909 (88.50%) | 11/49 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 33,572 | 33,512 (99.82%) | 43/46 | 43/3 | 0 |

## GitHub PRs merged in the last hour (1)

- `#11247` (2026-12-17T11:20:42Z): RE-001 #3929: preserve short heap strings and reset the append source on node #115
- `#11244` (2026-12-17T10:30:21Z): fix(optiontypeinfo-type2122-arm): parse map values with the shared 0x60c1190 model instead of refusing whitespace and nested braces
- `#11242` (2026-12-17T10:30:18Z): fix(byte-window-overlaps): unreadable registry or unknown revision is not a clean report
- `#11241` (2026-12-17T10:22:53Z): fix(register-census-delta): replace sharded prefix rows and refuse overlapping delta windows
- `#11240` (2026-12-17T10:34:19Z): fix(qword-insert-grow): validate and wrap the group refcount before mutating the group in the 0x5d9ee20 model
- `#11236` (2026-12-17T10:01:42Z): fix(probe-lookup): sign-extend 0x61c34a0 hash tail bytes (movsbl) in the #115 model
- `#11235` (2026-12-17T10:00:48Z): fix(lazy-resolver): read the callsite gate fields at native width in the 0x5f0e890 model
- `#11234` (2026-12-17T10:30:12Z): RE-002 #3929: match 292 node #115 dependency bodies across 94,321 bytes
- `#11232` (2026-12-17T09:51:32Z): fix(per-group-materialize): wrap the documented size-only allocator in the 0x5f6a630 model
- `#11231` (2026-12-17T10:34:15Z): fix(rvalue-string-concat): give heap concat result a real capacity in the 0x5d5ab60 model

## Recent commits on `origin/main`

- `0131625671 vaults: narrow deposit share update 0x44ad9e0, L1Map collect/entry rebuild at 591 vs 543 insns, B-tree Iter::next import residual (partial, #3925)`
- `aaf1ee1c4b foundation: 20 upper-half L1Map destructor FDEs (152/168/304-byte rows) equal a new probe outside relocation fields, 4,052 B newly registered (#3929)`
- `4fd434c023 foundation: 31 upper-half L1Map drop FDEs equal the alt-l1map-ops probes outside relocation fields, 6,206 B newly registered (#3929)`
- `274a56f980 RE-015 Issue #3909: compare the #115 crate-identity rebuild without checkout-path names`
- `da66694393 Merge remote-tracking branch 'origin/main'`
- `e1f94a8595 Merge remote-tracking branch 'origin/main'`
- `51f9918945 hl-node #3929: drop the duplicate cpufeatures patch left by merging e118a02430 and 2279058db9`
- `629bbb164d abci: match rmp_serde serialize_field for L1Map field quote_token_to_status at 0x5ab0a20 (280 B, relocation-qualified, key bound; 16-byte row type inferred, collect_seq not compared) (#3923)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `013162567`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
