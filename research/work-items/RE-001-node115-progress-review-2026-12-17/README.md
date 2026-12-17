# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T07:12:57Z`
- **Audited `origin/main` revision:** [`df19ff3c5`](https://github.com/lalalune/hyperliquid-source/commit/df19ff3c57831118f883d815c647f353d838a050)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+2,639 commits since baseline; 338 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; pre-push mass-delete guard live on 104 repos)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **16/102 (15.69%, ≈16%)** | +6 | 15 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **34,569,350 / 83,719,936 (41.29166%)** | +4,366,884 B | 87,597 relocation-qualified windows (+9,125) |
| Target `.text` bytes raw-equal | **33,907,912 / 83,719,936 (40.50160%)** | +4,171,279 B | 66,641/87,597 raw-equal windows (+7,435) |
| Whole-ELF bytes compared / raw-equal | **32.64461% / 32.02000%** | +4,366,884 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **3,890,572 / 83,719,936 (4.64713%)** | +2,032,963 B | 9,304 windows (+3,977); 3,079 raw-equal (+2,391) |
| First-party `.text` bytes raw-equal | **3,657,525 / 83,719,936 (4.36876%)** | +1,911,091 B | `progress.json` bodies: 95 raw-equal (+83) / 4438 normalized-only |
| Indexed unwind starts matched | **87,584 / 135,313 (64.72697%)** | +9,125 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **14** | -18 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 7 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 782,713 | 736,372 (94.08%) | 170/1294 | 2/278 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 19,720 | 19,386 (98.31%) | 74/99 | 64/9 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 38,568 | 36,308 (94.14%) | 54/91 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 33,824 | 32,050 (94.76%) | 77/104 | 0/44 | 10 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 123,421 | 117,619 (95.30%) | 116/350 | 0/249 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 34,478 | 31,611 (91.68%) | 34/154 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 356,389 | 332,171 (93.20%) | 470/1143 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,032,856 | 953,020 (92.27%) | 448/2218 | 0/643 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 200,429 | 195,440 (97.51%) | 17/218 | 0/53 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 65,518 | 60,480 (92.31%) | 130/299 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 128,776 | 120,796 (93.80%) | 166/461 | 0/416 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 125,682 | 122,052 (97.11%) | 360/561 | 0/508 | 1 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 81,576 | 74,780 (91.67%) | 3/320 | 3/232 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 45,730 | 41,799 (91.40%) | 76/165 | 0/152 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 45,132 | 44,171 (97.87%) | 126/152 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 58,854 | 58,646 (99.65%) | 149/154 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 58,507 | 56,102 (95.89%) | 144/189 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 293,772 | 283,602 (96.54%) | 370/460 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 195,319 | 183,510 (93.95%) | 10/375 | 0/289 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 23,170 | 20,859 (90.03%) | 2/97 | 2/94 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 74,961 | 70,628 (94.22%) | 56/306 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 36,864 | 32,419 (87.94%) | 2/35 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,313 | 33,704 (98.23%) | 25/59 | 24/29 | 0 |

## GitHub PRs merged in the last hour (7)

- `#11205` (2026-12-17T07:06:45Z): fix(record-write-caller): length-prefix varint wraps at dword width
- `#11204` (2026-12-17T07:05:43Z): fix(chain-reset): release the acquired state when dispatch raises in the 0x5d4dc00 model
- `#11203` (2026-12-17T07:05:40Z): fix(plain-table-index): hash seed wraps at dword width like the sibling model
- `#11202` (2026-12-17T07:05:36Z): big_dispose: apply flag-set sort/unique to the pair array in memory
- `#11195` (2026-12-17T06:31:27Z): fix(hashlinklist-insert): varint32 decoder wraps at dword width
- `#11192` (2026-12-17T06:28:11Z): fix(reversed-sum): apply the in-place reversal and flag clear to the holder in the 0x5d532e0 model
- `#11191` (2026-12-17T06:30:02Z): fix(step-fill): length-prefix varint wraps at dword width

## Recent commits on `origin/main`

- `df19ff3c5 info-api: rebuild the four name-checked request wrappers 0x2968470, 0x2968810, 0x2968b40, 0x2968e70 (3,343 B) (#3921)`
- `fe4a383ca RE-001: re-sync evidence_sha256 pin for orderbook-into-iter-drop-wave1/comparison.json after ced19b2c5`
- `1a12f5847 constants: read sharded byte-windows registry in json-default-order verify and thinlto test (#3909)`
- `348ae97b0 RE-011: #115 chain specs carry constant base-fee params (8, 2); interpret the fee-history lookup 0x2a212d6..0x2a21414 and resolve it in eth_feeHistory`
- `d069949e4 RE-012 #3911: #115 external tx builder 0x29f7780 caps (peer, 3998) at 2 like 0x29f7280, with no node-IP gate`
- `03404f217 Verify #115 Peers response limits and invalid-marker diagnostics`
- `1a5d79d59 RE-012 #3927: account for the 24-byte #115 Peers record before decoding rows`
- `ced19b2c5 orderbook(#3915): restore already-registered RE-006-i3915-orderbook-into-iter-drop-wave1 pinned digest`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `df19ff3c5`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
