# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T05:13:02Z`
- **Audited `origin/main` revision:** [`9cdb1113c`](https://github.com/lalalune/hyperliquid-source/commit/9cdb1113ce3a1745aa3a6ec58bfc99612c961772)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+1,962 commits since baseline; 538 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active across 16x32GB Boat xlarge boxes (all 32 on claude after codex hit ChatGPT usage cap at 04:41Z; 4 fleets)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **10/102 (9.80%, ≈10%)** | +0 | 9 build + 1 mapping gates supported by independent review; 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **31,442,594 / 83,719,936 (37.55688%)** | +1,240,128 B | 81,151 relocation-qualified windows (+2,679) |
| Target `.text` bytes raw-equal | **30,900,497 / 83,719,936 (36.90937%)** | +1,163,864 B | 61,753/81,151 raw-equal windows (+2,547) |
| Whole-ELF bytes compared / raw-equal | **29.69195% / 29.18003%** | +1,240,128 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **2,247,231 / 83,719,936 (2.68422%)** | +389,622 B | 5,844 windows (+517); 2,300 raw-equal (+1,612) |
| First-party `.text` bytes raw-equal | **2,132,479 / 83,719,936 (2.54716%)** | +386,045 B | `progress.json` bodies: 82 raw-equal (+70) / 4437 normalized-only |
| Indexed unwind starts matched | **81,138 / 135,313 (59.96320%)** | +2,679 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **18** | -14 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 1 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 597,917 | 564,973 (94.49%) | 164/910 | 2/278 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 16,616 | 16,265 (97.89%) | 51/73 | 51/14 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 31,645 | 28,989 (91.61%) | 3/81 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 24,879 | 22,382 (89.96%) | 32/89 | 0/44 | 14 |
| `consensus` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 111,955 | 107,275 (95.82%) | 116/302 | 0/249 | 0 |
| `node-runtime` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 26,255 | 22,911 (87.26%) | 8/123 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 38,845 | 34,595 (89.06%) | 64/151 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 295,205 | 282,474 (95.69%) | 391/684 | 0/643 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 188,982 | 182,070 (96.34%) | 15/212 | 0/53 | 0 |
| `exchange` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 57,396 | 52,549 (91.56%) | 127/290 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 120,065 | 112,706 (93.87%) | 165/436 | 0/416 | 0 |
| `risk` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 117,071 | 113,658 (97.08%) | 252/527 | 0/508 | 1 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 57,516 | 52,129 (90.63%) | 3/263 | 3/232 | 0 |
| `fees` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 40,714 | 37,112 (91.15%) | 73/160 | 0/152 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 27,806 | 27,358 (98.39%) | 115/129 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 50,224 | 48,875 (97.31%) | 123/144 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 58,507 | 56,102 (95.89%) | 144/189 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 127,759 | 126,404 (98.94%) | 370/425 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 136,723 | 127,550 (93.29%) | 0/314 | 0/289 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 17,648 | 15,654 (88.70%) | 2/90 | 2/88 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 55,031 | 53,823 (97.80%) | 56/174 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 14,404 | 13,146 (91.27%) | 2/24 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,068 | 33,479 (98.27%) | 24/54 | 24/29 | 0 |

## GitHub PRs merged in the last hour (1)

- `#11164` (2026-12-17T04:14:03Z): RE-001 #3906 match four node #115 lazy L1Map insertions and trace eight calls

## Recent commits on `origin/main`

- `9cdb1113c RE-001 #3929: regenerate #115 catalogue on current main (make catalogue)`
- `e70f7f0b6 RE-007: #115 state load rebuilds custom margin tables via 0x3896d80 and 0x2da0cd0 without the 0x469be20 validator`
- `6380a61e6 RE-011: Refresh the #115 bridge agent-builder probe lock after f451f3776; 0x4526e40 still matches`
- `49acd2431 RE-009: Refresh 23 #115 storage packet locks stale since 3dd891ad2; comparison outcomes unchanged`
- `51293fae4 RE-010: Type the Main OI fields in four #115 DEX disable-precedence comparisons`
- `8d0dc96c1 fix(storage): unwrap prior_candidate in Wave 1 and Wave 2 relocation rebuild.py for post-promotion idempotence`
- `b22a9a840 vaults: route #3925 packets through the sharded byte registry; apply Debug literals (#3925)`
- `757fa5abf exchange: call chain ties 0x239afd0 to the begin-block body 0x2bdf8f0 via hook 0x2dcf770 (#3919)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `9cdb1113c`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
