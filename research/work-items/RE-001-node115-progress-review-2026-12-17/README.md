# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T19:13:15Z`
- **Audited `origin/main` revision:** [`320be4919`](https://github.com/lalalune/hyperliquid-source/commit/320be49190cb31477e6e0f7acb0b37e03c8b7ecd)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+5,000 commits since baseline; 75 commits in the last hour)
- **Active worker fleet:** Boat usage_depleted (-$62.64, hourly auto-resume watcher armed); 2-3 surgical Mac-safe Linux x86-64 cross-compile workers active conserving Gemini quota (10% left until 21:18:37 UTC 100% reset); all 6 #587 snapshot rescues (+340+ KB) landed; foundation >5.04 MB FP, serialization down to 10 FDEs for 4/4, risk 6->5 mm (repo 14 mm); 22 open issues, 2 open PRs (16 merged/1h)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **75/102 (73.53%, ≈74%)** | +65 | 23 build + 23 mapping + 23 behavior + 1 identity gates + 5/9 delivery (RR-05, RR-06, RR-07, RR-09, RR-10; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **70/92 (76.09%)** | +1 | 23/23 mapped, 23/23 built, 23/23 behavior, 1/23 identity; 1/23 complete components |
| Target `.text` bytes compared | **55,151,331 / 83,719,936 (65.87598%)** | +24,948,865 B | 111,592 relocation-qualified windows (+33,120) |
| Target `.text` bytes raw-equal | **53,130,094 / 83,719,936 (63.46170%)** | +23,393,461 B | 68,559/111,592 raw-equal windows (+9,353) |
| Whole-ELF bytes compared / raw-equal | **52.08064% / 50.17194%** | +24,948,865 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **12,960,403 / 83,719,936 (15.48067%)** | +11,102,794 B | 16,969 windows (+11,642); 4,214 raw-equal (+3,526) |
| First-party `.text` bytes raw-equal | **12,261,257 / 83,719,936 (14.64556%)** | +10,514,823 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7064 normalized-only |
| Indexed unwind starts matched | **111,579 / 135,313 (82.45993%)** | +33,120 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **14** | -18 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **22 / 2** | PRs -55 | 16 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 5,087,635 | 4,793,970 (94.23%) | 276/4971 | 172/1353 | 0 |
| `serialization` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 59,262 | 58,016 (97.90%) | 133/172 | 82/48 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 61,504 | 58,110 (94.48%) | 64/126 | 54/37 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 77,037 | 73,934 (95.97%) | 90/176 | 77/29 | 7 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 287,783 | 273,106 (94.90%) | 186/718 | 116/235 | 0 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 141,686 | 134,668 (95.05%) | 163/477 | 34/120 | 2 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 647,172 | 616,741 (95.30%) | 499/1787 | 470/1146 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,330,738 | 2,168,203 (93.03%) | 559/3095 | 448/1781 | 0 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 539,062 | 526,138 (97.60%) | 48/546 | 17/227 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 383,549 | 362,103 (94.41%) | 212/431 | 133/187 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 276,838 | 260,077 (93.95%) | 226/613 | 166/298 | 0 |
| `risk` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 217,059 | 208,165 (95.90%) | 363/651 | 360/210 | 5 |
| `assets` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 400,195 | 374,848 (93.67%) | 111/469 | 3/338 | 0 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,681 | 161,284 (93.40%) | 80/243 | 76/89 | 0 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 133,285 | 125,776 (94.37%) | 126/225 | 126/26 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 194,061 | 188,946 (97.36%) | 164/284 | 150/10 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 472,208 | 453,960 (96.14%) | 148/276 | 144/58 | 0 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 639,920 | 625,441 (97.74%) | 386/550 | 372/113 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 484,274 | 458,586 (94.70%) | 190/476 | 10/365 | 0 |
| `l1-shared` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 78,213 | 74,356 (95.07%) | 50/145 | 5/99 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,526 | 166,433 (96.47%) | 78/417 | 56/250 | 0 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 67,343 | 62,282 (92.48%) | 19/74 | 6/41 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/4 | 0 |

## GitHub PRs merged in the last hour (16)

- `#11340` (2026-12-17T19:01:13Z): RE-002 #3929: recover 179 node #115 Rust comparisons from two fork probes and the JSON reader builds
- `#11339` (2026-12-17T18:58:46Z): RE-001: preserve Cleanable state and skip null releases
- `#11337` (2026-12-17T19:05:25Z): fix(record-copy): read wide-zero dest/source/text as the null qwords in the 0x5d4fce0 model
- `#11336` (2026-12-17T19:05:54Z): fix(take-record): read wide-zero out/source as the null qwords in the 0x5d4e420 model
- `#11334` (2026-12-17T18:59:12Z): fix(keyed-lookup): read the node pointer as a null qword, not only None, in the 0x606c680 model
- `#11333` (2026-12-17T18:55:15Z): RE-001: verify 17 node115 Rust buffer drops and all 68 conditional skip targets
- `#11332` (2026-12-17T18:47:08Z): RE-001: verify 14 node115 buffer drops against unplaced Rust compiler sections
- `#11331` (2026-12-17T18:44:12Z): fix(stats-emit): read the object pointer as a null qword, not only None, in the 0x5d52020 model
- `#11330` (2026-12-17T18:42:03Z): fix(fallback-lookup): read the object pointer as a null qword, not only None, in the 0x5d52b60 model
- `#11329` (2026-12-17T18:52:45Z): fix(fragmented-tombstone-iterator): read null fragment-list, upper-bound and shared-ptr pointers as null qwords, not only None

## Recent commits on `origin/main`

- `320be49190 RE-008 #3908 #3918 #3919 #3925: SpotMeta/Aqav2/LogData/Outcome decoders Wave 13 multi-CGU (+292w / +320,550 B, 0 registry deps)`
- `9289ca77bb RE-001 #3906: reload the #115 take slot after fill and release the saved guard on unwind`
- `61299757de Merge PR #11338: preserve #115 capacity reads for non-embedded fields and check both list links (#3906)`
- `31eff351d1 RE-005 #3912 Resolve 678 Action calls from independent node #115 serializer families`
- `d8060296d1 Merge pull request #11336 from manuelinee/fix/take-record-null-out-source-r0136`
- `b2b359fc70 Merge pull request #11337 from manuelinee/fix/record-copy-null-qwords-r0136`
- `efb23fd277 RE-011 #3917: defer #115 Withdraw3 balance reads until the fee and request checks pass`
- `4603c6b20b RE-011 #3917: defer #115 Withdraw3 balance reads until the fee and request checks pass`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `320be4919`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
