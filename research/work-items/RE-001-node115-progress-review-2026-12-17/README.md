# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T16:12:50Z`
- **Audited `origin/main` revision:** [`32add7630`](https://github.com/lalalune/hyperliquid-source/commit/32add7630b3c6a616b5a9bdcc01871a770452b85)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,693 commits since baseline; 114 commits in the last hour)
- **Active worker fleet:** 31 Antigravity-Native Boat-Compute workers across 16x32GB Boat boxes (35 total swarm agents; parked cleanly per #503 ahead of 16:18:37 UTC Gemini 100% quota reset; TTLs to 2026-12-18T12:18Z); HISTORIC SWEEP -> 75/102 (73.53%) honest milestones: 23/23 mapped (100%), 23/23 built (100%), 23/23 behavior (100%), 1/23 identity (constants 4/4 live in progress.json 70/92!), 5/9 required delivery (RR-05/06/07/09/10) + RR-11 conditional; shattered 60% raw-equal & 62%+ .text

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **75/102 (73.53%, ≈74%)** | +65 | 23 build + 23 mapping + 23 behavior + 1 identity gates + 5/9 delivery (RR-05, RR-06, RR-07, RR-09, RR-10; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **70/92 (76.09%)** | +1 | 23/23 mapped, 23/23 built, 23/23 behavior, 1/23 identity; 1/23 complete components |
| Target `.text` bytes compared | **52,336,670 / 83,719,936 (62.51399%)** | +22,134,204 B | 108,089 relocation-qualified windows (+29,617) |
| Target `.text` bytes raw-equal | **50,503,930 / 83,719,936 (60.32486%)** | +20,767,297 B | 68,401/108,089 raw-equal windows (+9,195) |
| Whole-ELF bytes compared / raw-equal | **49.42269% / 47.69199%** | +22,134,204 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **11,756,786 / 83,719,936 (14.04299%)** | +9,899,177 B | 15,773 windows (+10,446); 4,138 raw-equal (+3,450) |
| First-party `.text` bytes raw-equal | **11,116,044 / 83,719,936 (13.27765%)** | +9,369,610 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7064 normalized-only |
| Indexed unwind starts matched | **108,076 / 135,313 (79.87111%)** | +29,617 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 12** | PRs -45 | 1 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,823,548 | 4,549,221 (94.31%) | 276/4570 | 172/1353 | 0 |
| `serialization` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 49,952 | 48,728 (97.55%) | 91/162 | 82/48 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 51,726 | 48,973 (94.68%) | 64/119 | 54/37 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 74,027 | 70,924 (95.81%) | 86/166 | 77/29 | 7 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 228,203 | 216,450 (94.85%) | 183/636 | 116/235 | 0 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 132,148 | 125,861 (95.24%) | 162/466 | 34/120 | 2 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 639,158 | 609,191 (95.31%) | 499/1756 | 470/1146 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,138,632 | 1,975,747 (92.38%) | 535/2765 | 448/1781 | 0 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 393,060 | 383,968 (97.69%) | 48/478 | 17/227 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 220,466 | 208,493 (94.57%) | 212/408 | 133/187 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 239,560 | 225,237 (94.02%) | 226/532 | 166/298 | 0 |
| `risk` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 203,437 | 195,478 (96.09%) | 363/631 | 360/210 | 7 |
| `assets` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 208,024 | 194,164 (93.34%) | 111/429 | 3/338 | 0 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 152,142 | 141,914 (93.28%) | 80/232 | 76/89 | 0 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 90,131 | 86,040 (95.46%) | 126/200 | 126/26 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 189,202 | 184,254 (97.38%) | 164/273 | 150/10 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 463,791 | 446,000 (96.16%) | 148/269 | 144/58 | 0 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 634,415 | 620,263 (97.77%) | 384/535 | 372/113 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 482,158 | 456,667 (94.71%) | 190/472 | 10/365 | 0 |
| `l1-shared` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 72,532 | 68,949 (95.06%) | 50/138 | 5/99 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,526 | 166,433 (96.47%) | 78/417 | 56/250 | 0 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 61,576 | 56,975 (92.53%) | 19/72 | 6/41 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/4 | 0 |

## GitHub PRs merged in the last hour (1)

- `#11283` (2026-12-17T15:22:20Z): fix(distinct-key-sum): fault on a null head/next/entry pointer instead of reading null-address records in the 0x5f90da0 model
- `#11282` (2026-12-17T15:04:22Z): fix(byte-getter): refuse a bytearray-subclass vector in the 0x5d51c20 model
- `#11281` (2026-12-17T15:04:16Z): fix(drain-driver): refuse non-callable callbacks before any state lands
- `#11280` (2026-12-17T15:04:12Z): fix(element-prepare): refuse a subclass counter before zeroing any element
- `#11279` (2026-12-17T14:49:08Z): fix(record-insert): refuse a malformed out status before any phase mutates the owner
- `#11278` (2026-12-17T14:46:51Z): fix(record-reset): read the saved +0x08 pointer as a null qword, not only None, in the 0x5d51d80 model
- `#11277` (2026-12-17T14:44:14Z): RE-002 #3929: reproduce 85 node #115 Rust functions and withdraw placed 0x231ab80
- `#11276` (2026-12-17T14:46:46Z): fix(sibling-driver): read the lazy first qword as null, not only None, in the 0x5f140c0 model
- `#11275` (2026-12-17T14:47:42Z): fix(lazy-init-callback): read the first qword as null, not only None, in the 0x605e860 model
- `#11274` (2026-12-17T14:46:42Z): fix(table-entry): refuse a non-list table base instead of aliasing an entry

## Recent commits on `origin/main`

- `32add7630b Merge remote-tracking branch 'origin/main'`
- `756e8fcda8 dex-registry(#3920): match 4 node #115 Slot lifecycle FDEs (+2,188 B)`
- `f68f06e71f Merge remote-tracking branch 'origin/main' into HEAD`
- `e328f5341d RE-005 (#3907): serialization first-party enum SizeWriter encoders 0x58200f0, 0x2cd6aa0, 0x542cfc0 (+2,371 B, 80 relocs, 5/5 negative controls) on node #115 a6e2897c`
- `3875d30870 Merge remote-tracking branch 'origin/main'`
- `c7991721f9 Merge remote-tracking branch 'origin/main'`
- `1c7b733b42 RE-004 #3913: match FeeSchedule::net_fee_solvency 0x36a58d0 (1,136/1,136 B, 34 relocs, 0 diffs)`
- `d5565c557c RE-002: add zero-dep sysroot rust-alloc/rust-core BTree and slice::sort wave1 (+41 FDEs / +14,477 B)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `32add7630`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
