# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T10:13:07Z`
- **Audited `origin/main` revision:** [`b120053ef`](https://github.com/lalalune/hyperliquid-source/commit/b120053efb5c2d44684884e926d62db0dc5e0caa)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+3,532 commits since baseline; 251 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; 23/23 offline-clean + pre-push Cargo.lock guard live on 17 boxes)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **39,825,937 / 83,719,936 (47.57043%)** | +9,623,471 B | 96,571 relocation-qualified windows (+18,099) |
| Target `.text` bytes raw-equal | **38,820,978 / 83,719,936 (46.37005%)** | +9,084,345 B | 68,027/96,571 raw-equal windows (+8,821) |
| Whole-ELF bytes compared / raw-equal | **37.60853% / 36.65952%** | +9,623,471 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **6,377,601 / 83,719,936 (7.61778%)** | +4,519,992 B | 11,662 windows (+6,335); 3,784 raw-equal (+3,096) |
| First-party `.text` bytes raw-equal | **6,018,600 / 83,719,936 (7.18897%)** | +4,272,166 B | `progress.json` bodies: 3122 raw-equal (+3,110) / 7062 normalized-only |
| Indexed unwind starts matched | **96,558 / 135,313 (71.35900%)** | +18,099 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 4** | PRs -53 | 6 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,972,971 | 1,871,322 (94.85%) | 206/2253 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 40,732 | 40,040 (98.30%) | 90/146 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 50,538 | 47,951 (94.88%) | 64/136 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 55,917 | 54,123 (96.79%) | 88/131 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 185,438 | 174,711 (94.22%) | 116/617 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 63,454 | 60,176 (94.83%) | 123/320 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 621,177 | 577,675 (93.00%) | 475/1757 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 874,216 | 802,988 (91.85%) | 468/1576 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 241,775 | 235,207 (97.28%) | 29/344 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 113,200 | 105,848 (93.51%) | 190/399 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 138,605 | 130,472 (94.13%) | 217/467 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 154,508 | 148,526 (96.13%) | 360/589 | 360/210 | 7 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 130,824 | 121,517 (92.89%) | 111/395 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 54,786 | 50,066 (91.38%) | 77/178 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 65,780 | 63,328 (96.27%) | 126/182 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 104,879 | 102,423 (97.66%) | 158/236 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 456,121 | 430,991 (94.49%) | 148/257 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 610,597 | 584,600 (95.74%) | 376/520 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 217,254 | 207,737 (95.62%) | 190/413 | 10/365 | 0 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 29,866 | 28,464 (95.31%) | 49/119 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 92,773 | 87,434 (94.25%) | 65/351 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 68,568 | 59,447 (86.70%) | 15/228 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 33,622 | 33,554 (99.80%) | 43/48 | 45/2 | 0 |

## GitHub PRs merged in the last hour (6)

- `#11236` (2026-12-17T10:01:42Z): fix(probe-lookup): sign-extend 0x61c34a0 hash tail bytes (movsbl) in the #115 model
- `#11235` (2026-12-17T10:00:48Z): fix(lazy-resolver): read the callsite gate fields at native width in the 0x5f0e890 model
- `#11232` (2026-12-17T09:51:32Z): fix(per-group-materialize): wrap the documented size-only allocator in the 0x5f6a630 model
- `#11230` (2026-12-17T09:56:02Z): fix(options-map-host): refuse whitespace-only key as empty key in the 0x609e510 model
- `#11228` (2026-12-17T09:30:39Z): fix(string-move): a null source pointer takes the buffer-exchange arm in the 0x5d49a10 model
- `#11223` (2026-12-17T09:16:48Z): fix(registry-factory-dispatch): release the replaced control block in SharedSlot store/release

## Recent commits on `origin/main`

- `b120053efb Merge remote-tracking branch 'origin/main'`
- `9fcbf4d04a RE-010 #3914: Link the #115 restored layout-A box to the selector: loader 0x2cc1120's "fresh" arm puts the 0x2cc19ea materializer result at result +0x380, which 0x2cbbbe0 copies and poller 0x2cb6500 passes as 0x5a6bfb0's rdi`
- `d874f4f064 action-dispatch: match router-2 name spec handler 0x5349c80 relocation-qualified (267 B, 252 raw-equal) (#3924)`
- `87d6e3c6f0 RE-011 (#3921): reconstruct info-api WebData2::serialize 0x2f13180 (+809 B, 29/30 relocs, 99.51% raw-equal)`
- `d4c74d2e68 foundation: add replay logs to the lock-local and line-writer placement packets (#3906)`
- `37286d09f4 consensus: bincode-fork VecDeque<T> VecWriter encode 0x58272e0, 272/272 non-relocation bytes, 280 B relocation-qualified, newly registered as dependency (#3926)`
- `317e19ebbd RE-010 #3912 Validate full-width chain IDs from node #115 MessagePack to signer recovery`
- `55cca7dae6 constants: STATIC_CONFIG consumer 0x25f77a0 (action-wire error message helper) relocation-qualified 586 B, 490 raw-equal, newly registered under action-wire; 2 twins not credited (#3909)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `b120053ef`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
