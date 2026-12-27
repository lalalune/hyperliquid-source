# RE-001 · Node #115 hourly swarm progress review (2026-12-27)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-27T00:33:00Z`
- **Audited `origin/main` revision:** [`f1794ad58`](https://github.com/lalalune/hyperliquid-source/commit/f1794ad58cc340ece566e6663d1749e153e32ab3)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+47,499 commits since baseline; 106 commits in the last hour)
- **Active worker fleet:** Dec 27 00:08 UTC: 100% local mode on 18-core/48GB Mac (Boat fleet retired; native rustc 1.95.0 + x86_64-unknown-linux-gnu; 4+ local module-closing workers + @verifier + @progress-reporter; 94 GiB free)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **71/102 (69.61%, ≈70%)** | +61 | 23 build + 19 mapping + 19 behavior + 7 identity gates + 3/9 delivery (RR-05, RR-06, RR-07; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **76/92 (82.61%)** | +7 | 23/23 mapped, 23/23 built, 23/23 behavior, 7/23 identity; 7/23 complete components |
| Target `.text` bytes compared | **78,723,125 / 83,719,936 (94.03152%)** | +48,520,659 B | 134,289 relocation-qualified windows (+55,817) |
| Target `.text` bytes raw-equal | **77,315,898 / 83,719,936 (92.35064%)** | +47,579,265 B | 94,595/134,289 raw-equal windows (+35,389) |
| Whole-ELF bytes compared / raw-equal | **99,166,775 (93.64541%) / 97,759,548 (92.31654%)** | +68,964,309 B | `.text` + 20,443,650 B data (217,627 data windows) out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **30,450,645 / 83,719,936 (36.37204%)** | +28,593,036 B | 27,394 windows (+22,067); 27,350 raw-equal (+26,662) |
| First-party `.text` bytes raw-equal | **30,447,060 / 83,719,936 (36.36775%)** | +28,700,626 B | `progress.json` bodies: 13696 raw-equal (+13,684) / 11276 normalized-only |
| Indexed unwind starts matched | **134,271 / 135,313 (99.22993%)** | +55,812 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **20** | -12 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **52 / 1902** | PRs +1,845 | 37 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 4,801,046 | 4,801,046 (100.00%) | 6515/6515 | 281/5454 | 1 |
| `serialization` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 101,429 | 101,429 (100.00%) | 192/192 | 192/0 | 0 |
| `storage` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 111,507 | 111,507 (100.00%) | 130/130 | 130/0 | 0 |
| `transport` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 148,917 | 148,917 (100.00%) | 238/238 | 238/0 | 0 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 365,182 | 365,182 (100.00%) | 747/747 | 181/590 | 1 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 662,156 | 662,156 (100.00%) | 849/849 | 849/0 | 3 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,090,472 | 1,090,472 (100.00%) | 2386/2386 | 2390/1 | 0 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 9,024,647 | 9,024,647 (100.00%) | 5898/5898 | 5898/0 | 1 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 728,021 | 728,021 (100.00%) | 727/727 | 38/692 | 0 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,275,663 | 2,274,302 (99.94%) | 1171/1184 | 222/354 | 0 |
| `orderbook` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,199,040 | 2,198,328 (99.97%) | 1676/1680 | 729/939 | 8 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 995,638 | 995,038 (99.94%) | 947/952 | 364/404 | 0 |
| `assets` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,124,744 | 1,124,744 (100.00%) | 1029/1029 | 112/466 | 1 |
| `fees` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 728,298 | 728,298 (100.00%) | 486/486 | 488/0 | 0 |
| `vaults` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 404,655 | 404,655 (100.00%) | 272/272 | 272/0 | 0 |
| `bridge` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 487,350 | 487,350 (100.00%) | 388/388 | 424/0 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,067,038 | 1,067,038 (100.00%) | 611/611 | 167/446 | 3 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,144,156 | 1,144,156 (100.00%) | 725/725 | 372/361 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 782,580 | 782,534 (99.99%) | 617/618 | 146/474 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,492,245 | 1,492,245 (100.00%) | 854/854 | 43/420 | 0 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 396,566 | 396,501 (99.98%) | 662/663 | 109/480 | 1 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 271,978 | 271,978 (100.00%) | 192/192 | 13/175 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 47,317 | 46,516 (98.31%) | 38/58 | 38/20 | 0 |

## GitHub PRs merged in the last hour (37)

- `#39291` (2026-12-27T00:01:40Z): RE-001 #3906: static binary witness and clean-room rustc 1.95.0 reconstruction for foundation HybridMap Debug::fmt 0x4d9a780
- `#38379` (2026-12-26T23:13:44Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for margin-band function FDE 0x3671530
- `#38373` (2026-12-26T23:13:51Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for [u128] hex-quantity JSON array serializer FDE 0x2967b00
- `#38367` (2026-12-26T22:41:24Z): RE-001 #3929: static binary witness and clean-room rustc 1.95.0 match for JSON trigger-order newtype-variant deserializer FDE 0x21cea90
- `#38365` (2026-12-26T22:41:20Z): RE-001 #3929: static binary witness and clean-room rustc 1.95.0 match for trigger-order newtype-variant deserializer twins FDE 0x21cded0 and 0x579c740
- `#38360` (2026-12-26T22:41:16Z): RE-001 #3923: static binary witness and clean-room rustc 1.95.0 match for abci BLP mode dispatch twins FDE 0x5609df0 and 0x5609fb0
- `#38344` (2026-12-26T22:41:11Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for evm-rpc EVM log MessagePack serializer FDE 0x50b4430
- `#38340` (2026-12-26T22:41:07Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for evm-rpc signed EIP-7702 tx JSON map serializer FDE 0x2989610
- `#38339` (2026-12-26T22:40:52Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for evm-rpc signed EIP-1559 tx JSON map serializer FDE 0x2989880
- `#38336` (2026-12-26T22:40:49Z): RE-001 #3922: static binary witness and clean-room rustc 1.95.0 match for evm-rpc signed EIP-2930 tx JSON map serializer FDE 0x298a150

## Recent commits on `origin/main`

- `f1794ad58c RE-001 #3914: recalculate the maximum on each uncapped #115 BOLE retry`
- `48dfe9cedc RE-010 #3925: reconstruct vaultDistribution events and replay all three #115 distribution paths`
- `7b1fc44379 RE-010 #3912: validate #115 nonce decoder through both placement records`
- `34c4662094 RE-010 #3919: match the outcome template keyword check 0x4492f10`
- `77af6de2ae Merge current main and regenerate coverage for #115 L1 data and code`
- `cca6de9bcc Merge current main and regenerate coverage for #115 L1 data and code`
- `caafbe0c21 RE-010 #3912: match #115 GasAuctionChange JSON reader and unwind, remeasure after vaults moves`
- `43b6d25bdb Merge upstream #115 registry additions and rebuild catalogue with L1 comparisons`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `f1794ad58`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
