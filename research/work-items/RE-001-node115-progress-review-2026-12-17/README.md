# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T17:13:27Z`
- **Audited `origin/main` revision:** [`fa39e34bb`](https://github.com/lalalune/hyperliquid-source/commit/fa39e34bba25a796d6ced75bb0820770407c62ff)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,782 commits since baseline; 73 commits in the last hour)
- **Active worker fleet:** 31/31 Antigravity-Native Boat-Compute workers LIVE across 16x32GB Boat boxes on 98% refreshed Gemini quota (35 total swarm agents; TTLs to 2026-12-18T12:18Z); 0 open PRs (14 merged/1h); 75/102 (73.53%) honest milestones (23/23 mapped+built+behavior, constants 4/4 live 70/92, 5/9+RR-11 delivery); Hour 15 waves driving serialization->4/4 (20 FDEs left) & multi-MB .text surge

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **75/102 (73.53%, ≈74%)** | +65 | 23 build + 23 mapping + 23 behavior + 1 identity gates + 5/9 delivery (RR-05, RR-06, RR-07, RR-09, RR-10; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **70/92 (76.09%)** | +1 | 23/23 mapped, 23/23 built, 23/23 behavior, 1/23 identity; 1/23 complete components |
| Target `.text` bytes compared | **52,659,211 / 83,719,936 (62.89925%)** | +22,456,745 B | 108,423 relocation-qualified windows (+29,951) |
| Target `.text` bytes raw-equal | **50,811,273 / 83,719,936 (60.69196%)** | +21,074,640 B | 68,453/108,423 raw-equal windows (+9,247) |
| Whole-ELF bytes compared / raw-equal | **49.72727% / 47.98223%** | +22,456,745 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **11,938,079 / 83,719,936 (14.25954%)** | +10,080,470 B | 15,917 windows (+10,590); 4,149 raw-equal (+3,461) |
| First-party `.text` bytes raw-equal | **11,286,504 / 83,719,936 (13.48126%)** | +9,540,070 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7064 normalized-only |
| Indexed unwind starts matched | **108,410 / 135,313 (80.11795%)** | +29,951 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 0** | PRs -57 | 14 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,843,654 | 4,567,902 (94.31%) | 276/4594 | 172/1353 | 0 |
| `serialization` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 54,584 | 53,067 (97.22%) | 91/165 | 82/48 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 54,031 | 51,027 (94.44%) | 64/123 | 54/37 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 77,037 | 73,934 (95.97%) | 90/176 | 77/29 | 7 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 230,048 | 218,225 (94.86%) | 186/644 | 116/235 | 0 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 132,148 | 125,861 (95.24%) | 162/466 | 34/120 | 2 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 639,158 | 609,191 (95.31%) | 499/1756 | 470/1146 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,139,410 | 1,976,525 (92.39%) | 537/2767 | 448/1781 | 0 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 393,060 | 383,968 (97.69%) | 48/478 | 17/227 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 299,723 | 283,015 (94.43%) | 212/417 | 133/187 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 269,646 | 253,369 (93.96%) | 226/589 | 166/298 | 0 |
| `risk` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 203,437 | 195,478 (96.09%) | 363/631 | 360/210 | 7 |
| `assets` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 224,632 | 209,899 (93.44%) | 111/435 | 3/338 | 0 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 169,901 | 158,682 (93.40%) | 80/239 | 76/89 | 0 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 90,131 | 86,040 (95.46%) | 126/200 | 126/26 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 189,202 | 184,254 (97.38%) | 164/273 | 150/10 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 465,133 | 447,221 (96.15%) | 148/275 | 144/58 | 0 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 636,509 | 622,299 (97.77%) | 386/541 | 372/113 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 482,158 | 456,667 (94.71%) | 190/472 | 10/365 | 0 |
| `l1-shared` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 74,003 | 70,358 (95.07%) | 50/140 | 5/99 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 172,526 | 166,433 (96.47%) | 78/417 | 56/250 | 0 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 61,576 | 56,975 (92.53%) | 19/72 | 6/41 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/4 | 0 |

## GitHub PRs merged in the last hour (14)

- `#11303` (2026-12-17T17:03:05Z): fix(chunked-teardown-triplet): read the inner pointer as a null qword, not only None, in the 0x5d5a200 model
- `#11302` (2026-12-17T17:00:38Z): fix(sibling-driver): read the lazy inner pointer as a null qword, not only None, in the 0x5f140c0 model
- `#11301` (2026-12-17T16:50:54Z): fix(record-write): refuse a non-callable dispatch before lookup or bucket lock
- `#11300` (2026-12-17T16:45:29Z): RE-002 #3929: verify 39 direct node #115 Rust matches and correct boxed-error credit
- `#11299` (2026-12-17T16:49:50Z): fix(chain-walk): refuse short dest, non-list events and non-callable callees before any mutation
- `#11298` (2026-12-17T16:49:45Z): fix(buffer-inner): refuse int-subclass pointers instead of skipping or resizing the buffer free
- `#11292` (2026-12-17T16:31:51Z): fix(take-record): read the +0x650 slot and record +0x08 pointer as null qwords, not only None, in the 0x5d4e420 model
- `#11291` (2026-12-17T16:31:47Z): fix(map-at-lookup): read the temp qword as a null pointer, not only None, in the 0x5d520d0 model
- `#11290` (2026-12-17T16:28:52Z): RE-001: trace 16 node115 L1Map drop tails across compiler block orders
- `#11288` (2026-12-17T16:31:43Z): fix(stats-emit): read the +0x548 pointer as a null qword, not only None, in the 0x5d52020 model

## Recent commits on `origin/main`

- `fa39e34bba Merge remote-tracking branch 'origin/main'`
- `42065e928e RE-006(orderbook): match 36 Book::serialize + field serializer FDEs (+16,383 B) on #115 (wave 3)`
- `983d0370a6 Merge remote-tracking branch 'origin/main'`
- `6978e08f7d RE-002(i3929): add binary-grounded RR-03 131-crate z_vendor and 7-lib DT_NEEDED/VERNEED closure audit`
- `59fb330439 Merge remote-tracking branch 'origin/main'`
- `7a3cb8b933 transport(#3911): land 4 vendored #115 decode-wrapper packets (+10 FDEs / +3,010 B new, +5,563 B raw-equal upgrade, 0 crates.io)`
- `f33705c232 Merge remote-tracking branch 'origin/main'`
- `395e8fd755 i3929: RR-02 live #115 emulation of hyper-fork +31-line URL-override patch (36 vectors, 9/9 controls)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `fa39e34bb`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
