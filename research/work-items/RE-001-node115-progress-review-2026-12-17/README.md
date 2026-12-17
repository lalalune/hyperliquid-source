# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T18:13:03Z`
- **Audited `origin/main` revision:** [`8c68eca75`](https://github.com/lalalune/hyperliquid-source/commit/8c68eca75ee3f0f2d79c5262a36ab81461b2bc70)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,918 commits since baseline; 131 commits in the last hour)
- **Active worker fleet:** Boat hit usage_depleted (-$62.64) at 17:51Z (all 17 snapshots preserved & being rescued via Snapshot Read API; 6-worker Mac-safe Linux x86-64 cross-compile fallback active; hourly Boat auto-resume watcher armed); 22 open issues (-1), 2 open PRs (15 merged/1h); 75/102 (73.53%) honest milestones; serialization S3 landed (+72 windows / 81.5% raw-equal toward 2nd 4/4)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **75/102 (73.53%, ≈74%)** | +65 | 23 build + 23 mapping + 23 behavior + 1 identity gates + 5/9 delivery (RR-05, RR-06, RR-07, RR-09, RR-10; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **70/92 (76.09%)** | +1 | 23/23 mapped, 23/23 built, 23/23 behavior, 1/23 identity; 1/23 complete components |
| Target `.text` bytes compared | **54,554,288 / 83,719,936 (65.16284%)** | +24,351,822 B | 110,885 relocation-qualified windows (+32,413) |
| Target `.text` bytes raw-equal | **52,562,822 / 83,719,936 (62.78412%)** | +22,826,189 B | 68,553/110,885 raw-equal windows (+9,347) |
| Whole-ELF bytes compared / raw-equal | **51.51684% / 49.63625%** | +24,351,822 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **12,721,167 / 83,719,936 (15.19491%)** | +10,863,558 B | 16,720 windows (+11,393); 4,211 raw-equal (+3,523) |
| First-party `.text` bytes raw-equal | **12,025,352 / 83,719,936 (14.36379%)** | +10,278,918 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7064 normalized-only |
| Indexed unwind starts matched | **110,872 / 135,313 (81.93743%)** | +32,413 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **15** | -17 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **22 / 2** | PRs -55 | 15 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,949,630 | 4,666,569 (94.28%) | 276/4761 | 172/1353 | 0 |
| `serialization` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 56,539 | 55,440 (98.06%) | 133/168 | 82/48 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 61,504 | 58,110 (94.48%) | 64/126 | 54/37 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 77,037 | 73,934 (95.97%) | 90/176 | 77/29 | 7 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 287,783 | 273,106 (94.90%) | 186/718 | 116/235 | 0 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 132,148 | 125,861 (95.24%) | 162/466 | 34/120 | 2 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 647,172 | 616,741 (95.30%) | 499/1787 | 470/1146 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,329,256 | 2,153,513 (92.45%) | 557/3093 | 448/1781 | 0 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 539,062 | 526,138 (97.60%) | 48/546 | 17/227 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 360,217 | 340,219 (94.45%) | 212/429 | 133/187 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 276,838 | 260,077 (93.95%) | 226/613 | 166/298 | 0 |
| `risk` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 208,987 | 200,854 (96.11%) | 363/638 | 360/210 | 6 |
| `assets` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 351,539 | 328,670 (93.49%) | 111/464 | 3/338 | 0 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,681 | 161,284 (93.40%) | 80/243 | 76/89 | 0 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 132,932 | 125,457 (94.38%) | 126/224 | 126/26 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 194,061 | 188,946 (97.36%) | 164/284 | 150/10 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 465,133 | 447,221 (96.15%) | 148/275 | 144/58 | 0 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 639,920 | 625,441 (97.74%) | 386/550 | 372/113 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 484,274 | 458,586 (94.70%) | 190/476 | 10/365 | 0 |
| `l1-shared` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 78,213 | 74,356 (95.07%) | 50/145 | 5/99 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,526 | 166,433 (96.47%) | 78/417 | 56/250 | 0 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 67,343 | 62,282 (92.48%) | 19/74 | 6/41 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/4 | 0 |

## GitHub PRs merged in the last hour (15)

- `#11321` (2026-12-17T18:11:56Z): fix(range-tombstone-cache): read null tree, cleanable, buffer, control-block, slice and slot-cache pointers as null qwords, not only None
- `#11319` (2026-12-17T18:10:56Z): fix(shared-handle-copy): read the selector and copied control pointers as null qwords, not only None, in the 0x5d50400 model
- `#11317` (2026-12-17T18:09:10Z): fix(batch-lookup): refuse malformed run_batch shapes instead of silently skipping or miscounting
- `#11315` (2026-12-17T17:48:02Z): fix(stats-snapshot-insert): read null slot, source, old-node, header and message pointers as null qwords, not only None
- `#11314` (2026-12-17T17:57:11Z): RE-002 #3929: verify node #115 slice equality, collection drops and MessagePack dispatch
- `#11313` (2026-12-17T18:02:21Z): RE-001: register 16 node115 drop wrappers with compiler-linked tree witnesses
- `#11312` (2026-12-17T17:39:25Z): RE-008: trace ring-backed staking call input
- `#11311` (2026-12-17T17:54:22Z): RE-001 #3906: distinguish the two node #115 L1Map replacements and their child calls
- `#11310` (2026-12-17T17:26:31Z): fix(lazy-init-callback): read the inner pointer as a null qword, not only None, in the 0x605e860 model
- `#11309` (2026-12-17T17:39:25Z): RE-008: connect staking call output to a cleanup operand

## Recent commits on `origin/main`

- `8c68eca75e Merge pull request #11321 from kholid749/fix-range-tombstone-cache-null-qword`
- `b54225f3b2 Merge pull request #11319 from sSenkuuu/fix/shared-handle-null-qword-0045`
- `fb6498f463 RE-005: blinded zero-peeking relocation placement for 72 serialization windows (+28,961 B raw-equal, Wave 2) (#3907)`
- `fd2ada23af Merge pull request #11317 from manuelinee/fix/batch-lookup-run-batch-shapes-r0036`
- `e78688281e Merge remote-tracking branch 'origin/main' into HEAD`
- `5ec582bc5c rescue(#3920/#3926/#3922/#3913): dex-registry 257w unwind + consensus b32 (+6w/3.5KB) + evm-rpc b11 (+1w/3.4KB) + fees w4 (+2w/1.3KB)`
- `7bf0884888 RE-010: add alt-trading-state-json-trackers-and-value Wave 2 (+198 #115 FDEs, +155,181 B)`
- `e9420b4714 RE-008 #3928: carry the #115 exact-key reference into the staged staking reward rate`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `8c68eca75`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
