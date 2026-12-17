# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T13:12:54Z`
- **Audited `origin/main` revision:** [`cf5111c2b`](https://github.com/lalalune/hyperliquid-source/commit/cf5111c2b8bb6075c357003c75da064c0e17945d)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,160 commits since baseline; 193 commits in the last hour)
- **Active worker fleet:** 32/32 claude workers LIVE across 16x32GB Boat boxes (4 fleets x 8 slots: fleet-core, fleet-trading, fleet-chain, fleet-delivery; 0 auth errors/crashes; TTLs extended +24h to 2026-12-18T12:18Z; 82-191 GB free disk across all 16 boxes); shattered 55% raw-equal, 56.9%+ .text & >104K unwind starts; massive first-party wave across foundation, action-wire, dex-registry, info-api, bridge, abci, node-runtime & action-dispatch

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **47,668,947 / 83,719,936 (56.93859%)** | +17,466,481 B | 104,135 relocation-qualified windows (+25,663) |
| Target `.text` bytes raw-equal | **46,144,856 / 83,719,936 (55.11812%)** | +16,408,223 B | 68,125/104,135 raw-equal windows (+8,919) |
| Whole-ELF bytes compared / raw-equal | **45.01486% / 43.57562%** | +17,466,481 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **9,385,158 / 83,719,936 (11.21018%)** | +7,527,549 B | 14,437 windows (+9,110); 4,102 raw-equal (+3,414) |
| First-party `.text` bytes raw-equal | **8,890,727 / 83,719,936 (10.61961%)** | +7,144,293 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7063 normalized-only |
| Indexed unwind starts matched | **104,122 / 135,313 (76.94900%)** | +25,663 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **19** | -13 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 3** | PRs -54 | 4 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 3,751,043 | 3,544,474 (94.49%) | 267/3936 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 43,777 | 43,054 (98.35%) | 91/150 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 49,649 | 47,193 (95.05%) | 64/112 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 69,463 | 67,060 (96.54%) | 86/147 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 197,740 | 188,141 (95.15%) | 180/602 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 108,892 | 103,642 (95.18%) | 144/405 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 627,721 | 598,623 (95.36%) | 499/1735 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,674,666 | 1,542,404 (92.10%) | 532/2550 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 275,737 | 270,695 (98.17%) | 48/407 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 112,615 | 106,375 (94.46%) | 212/378 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 153,570 | 145,188 (94.54%) | 226/485 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 162,563 | 157,161 (96.68%) | 363/600 | 360/210 | 9 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 134,592 | 124,988 (92.86%) | 111/393 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 69,449 | 63,648 (91.65%) | 77/201 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 72,846 | 69,698 (95.68%) | 126/197 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 136,208 | 134,158 (98.49%) | 164/252 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 463,186 | 445,439 (96.17%) | 148/268 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 629,425 | 615,512 (97.79%) | 384/530 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 378,504 | 359,559 (94.99%) | 190/447 | 10/365 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 37,909 | 36,153 (95.37%) | 50/129 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 157,045 | 151,730 (96.62%) | 78/416 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 42,186 | 39,718 (94.15%) | 19/50 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/3 | 0 |

## GitHub PRs merged in the last hour (4)

- `#11261` (2026-12-17T13:01:46Z): fix(flag-drain-wait): read the watched field as a null qword, not only None, in the 0x5d51ab0 model
- `#11260` (2026-12-17T13:12:11Z): fix(byte-window-overlaps): malformed window range is an error, not a clean report
- `#11254` (2026-12-17T12:43:05Z): RE-002 #3929: withdraw #11234 placed credit and recover 19 unplaced Hyper bodies
- `#11252` (2026-12-17T12:18:19Z): fix(vaults-registry): refuse duplicate window ids instead of appending or collapsing them
- `#11247` (2026-12-17T11:20:42Z): RE-001 #3929: preserve short heap strings and reset the append source on node #115
- `#11244` (2026-12-17T10:30:21Z): fix(optiontypeinfo-type2122-arm): parse map values with the shared 0x60c1190 model instead of refusing whitespace and nested braces
- `#11242` (2026-12-17T10:30:18Z): fix(byte-window-overlaps): unreadable registry or unknown revision is not a clean report
- `#11241` (2026-12-17T10:22:53Z): fix(register-census-delta): replace sharded prefix rows and refuse overlapping delta windows
- `#11240` (2026-12-17T10:34:19Z): fix(qword-insert-grow): validate and wrap the group refcount before mutating the group in the 0x5d9ee20 model
- `#11236` (2026-12-17T10:01:42Z): fix(probe-lookup): sign-extend 0x61c34a0 hash tail bytes (movsbl) in the #115 model

## Recent commits on `origin/main`

- `cf5111c2b8 foundation: match global L1Map<u64, 128-byte value with String at 0x50>::entry 0x2db7800 (1453 B, relocation-qualified) (#3906)`
- `75e1a2b852 Merge pull request #11260 from manuelinee/fix/byte-window-overlaps-malformed-1906`
- `934cd62fe7 Merge remote-tracking branch 'origin/main'`
- `85e5d5ffaf Merge remote-tracking branch 'origin/main'`
- `88642df631 action-dispatch: match the class-gated transfer handler 0x283ca00 of the direct router for #115 (495 B) (#3924)`
- `4092d009ea RE-010 #3929: Pay funding for open positions in hl-node blocks`
- `980360be3b exchange: rebuild guard-and-forward 0x2c6bad0 (ok_or error 0x10a, forward 0x50-byte request to 0x3c34fd0; 285 B, 277/277 outside 2 relocs), 1 new window (partial, #3919)`
- `347aadbdbf foundation: small-FDE literal census adds an alloy deserialize harness, 80 -> 83 windows (#3929)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `cf5111c2b`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
