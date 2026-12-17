# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T15:12:49Z`
- **Audited `origin/main` revision:** [`287acc3e7`](https://github.com/lalalune/hyperliquid-source/commit/287acc3e7e720a620b36731b42b4010e947fbc67)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+4,569 commits since baseline; 199 commits in the last hour)
- **Active worker fleet:** 31/31 Antigravity-Native Boat-Compute workers LIVE across 16x32GB Boat boxes (pivoted seamlessly from exhausted Claude Max weekly limit onto gemini-4-neon-high; TTLs to 2026-12-18T12:18Z; 35 total swarm agents); +30 honest milestones in Hour 13 -> 53/102 (51.96%!), FIRST 4/4 COMPLETE COMPONENT (constants identity:true #453), FIRST DELIVERY REQUIREMENT (RR-07 Docker #430), shattered 61.5%+ .text & 0 open PRs (16 merged/1h)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **53/102 (51.96%, ≈52%)** | +43 | 21 build + 20 mapping + 10 behavior + 1 identity gates + 1/9 delivery (RR-07) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **51,862,324 / 83,719,936 (61.94740%)** | +21,659,858 B | 107,265 relocation-qualified windows (+28,793) |
| Target `.text` bytes raw-equal | **50,063,749 / 83,719,936 (59.79908%)** | +20,327,116 B | 68,395/107,265 raw-equal windows (+9,189) |
| Whole-ELF bytes compared / raw-equal | **48.97476% / 47.27632%** | +21,659,858 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **11,410,807 / 83,719,936 (13.62974%)** | +9,553,198 B | 15,381 windows (+10,054); 4,133 raw-equal (+3,445) |
| First-party `.text` bytes raw-equal | **10,793,557 / 83,719,936 (12.89246%)** | +9,047,123 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7064 normalized-only |
| Indexed unwind starts matched | **107,252 / 135,313 (79.26216%)** | +28,793 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 0** | PRs -57 | 16 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,731,930 | 4,466,159 (94.38%) | 276/4436 | 172/1353 | 0 |
| `serialization` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 46,074 | 45,244 (98.20%) | 91/156 | 82/48 | 0 |
| `storage` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 50,599 | 48,008 (94.88%) | 64/113 | 54/37 | 0 |
| `transport` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 69,463 | 67,076 (96.56%) | 86/147 | 77/29 | 7 |
| `consensus` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 227,168 | 215,529 (94.88%) | 183/627 | 116/235 | 0 |
| `node-runtime` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 127,107 | 121,103 (95.28%) | 160/451 | 34/120 | 2 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 632,345 | 603,018 (95.36%) | 499/1748 | 470/1146 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,078,126 | 1,920,444 (92.41%) | 535/2704 | 448/1781 | 0 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 282,005 | 276,532 (98.06%) | 48/421 | 17/227 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 218,834 | 206,939 (94.56%) | 212/404 | 133/187 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 235,996 | 221,803 (93.99%) | 226/517 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 203,437 | 195,478 (96.09%) | 363/631 | 360/210 | 7 |
| `assets` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 206,335 | 192,876 (93.48%) | 111/403 | 3/338 | 0 |
| `fees` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 150,768 | 140,674 (93.30%) | 77/228 | 76/89 | 0 |
| `vaults` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 90,131 | 86,040 (95.46%) | 126/200 | 126/26 | 0 |
| `bridge` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 179,197 | 174,555 (97.41%) | 164/260 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 463,791 | 446,000 (96.16%) | 148/269 | 144/58 | 0 |
| `staking` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 633,448 | 619,333 (97.77%) | 384/532 | 372/113 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 442,729 | 419,791 (94.82%) | 190/462 | 10/365 | 0 |
| `l1-shared` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 72,532 | 68,949 (95.06%) | 50/138 | 5/99 | 0 |
| `info-api` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 172,526 | 166,433 (96.47%) | 78/417 | 56/250 | 0 |
| `evm-rpc` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 59,894 | 55,459 (92.60%) | 19/70 | 6/41 | 0 |
| `constants` | 4/4 (100%) | 3/4 (75%, `MBB.`) | 36,372 | 36,114 (99.29%) | 43/47 | 43/4 | 0 |

## GitHub PRs merged in the last hour (16)

- `#11282` (2026-12-17T15:04:22Z): fix(byte-getter): refuse a bytearray-subclass vector in the 0x5d51c20 model
- `#11281` (2026-12-17T15:04:16Z): fix(drain-driver): refuse non-callable callbacks before any state lands
- `#11280` (2026-12-17T15:04:12Z): fix(element-prepare): refuse a subclass counter before zeroing any element
- `#11279` (2026-12-17T14:49:08Z): fix(record-insert): refuse a malformed out status before any phase mutates the owner
- `#11278` (2026-12-17T14:46:51Z): fix(record-reset): read the saved +0x08 pointer as a null qword, not only None, in the 0x5d51d80 model
- `#11277` (2026-12-17T14:44:14Z): RE-002 #3929: reproduce 85 node #115 Rust functions and withdraw placed 0x231ab80
- `#11276` (2026-12-17T14:46:46Z): fix(sibling-driver): read the lazy first qword as null, not only None, in the 0x5f140c0 model
- `#11275` (2026-12-17T14:47:42Z): fix(lazy-init-callback): read the first qword as null, not only None, in the 0x605e860 model
- `#11274` (2026-12-17T14:46:42Z): fix(table-entry): refuse a non-list table base instead of aliasing an entry
- `#11273` (2026-12-17T14:46:37Z): fix(element-visit-reset): refuse a non-callable visit before zeroing field 0

## Recent commits on `origin/main`

- `287acc3e7e Merge remote-tracking branch 'origin/main'`
- `35e7accf55 Merge remote-tracking branch 'origin/main' into HEAD`
- `624ab03525 RE-012 #3911: unify transport mapped inventory (192 owned FDEs / 137,014 B, 30 caller-inliners excluded, 6/6 controls; node #115 a6e2897c)`
- `cc8bf46978 Merge remote-tracking branch 'origin/main' into vaults-sub`
- `eab20db363 Merge remote-tracking branch 'origin/main'`
- `75ec395900 RE-008 #3915 #3919 #3926: fix v0 15-digit crate hash stripping in census.py & register remaining exchange/orderbook rmp_serde decoders (+705 KB, 0 registry deps)`
- `9e41f80e58 Merge remote-tracking branch 'origin/main'`
- `0257ee100e Merge remote-tracking branch 'origin/main'`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `287acc3e7`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
