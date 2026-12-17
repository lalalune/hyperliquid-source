# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T04:20:04Z`
- **Audited `origin/main` revision:** [`7695d31bb`](https://github.com/lalalune/hyperliquid-source/commit/7695d31bb612db42f4b8ff69ca6daf1683f9ccf1)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+1,496 commits since baseline; 781 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active across 16x32GB Boat xlarge boxes (16 codex + 16 claude, 4 fleets)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **10/102 (9.80%, ≈10%)** | +0 | 9 build + 1 mapping gates supported by independent review; 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **30,491,120 / 83,719,936 (36.42038%)** | +288,654 B | 79,107 relocation-qualified windows (+635) |
| Target `.text` bytes raw-equal | **29,995,527 / 83,719,936 (35.82842%)** | +258,894 B | 60,204/79,107 raw-equal windows (+998) |
| Whole-ELF bytes compared / raw-equal | **28.79345% / 28.32545%** | +288,654 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **2,126,029 / 83,719,936 (2.53945%)** | +268,420 B | 5,505 windows (+178); 778 raw-equal (+90) |
| First-party `.text` bytes raw-equal | **1,982,498 / 83,719,936 (2.36801%)** | +236,064 B | `progress.json` bodies: 36 raw-equal (+24) / 4463 normalized-only |
| Indexed unwind starts matched | **79,094 / 135,313 (58.45262%)** | +635 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **23** | -9 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 11** | PRs -46 | 3 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 578,306 | 547,696 (94.71%) | 157/791 | 2/278 | 3 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 14,253 | 13,123 (92.07%) | 6/62 | 5/54 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 24,575 | 21,981 (89.44%) | 3/69 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 22,461 | 20,257 (90.19%) | 30/79 | 0/44 | 17 |
| `consensus` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 104,923 | 95,001 (90.54%) | 0/285 | 0/249 | 0 |
| `node-runtime` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 23,255 | 20,247 (87.07%) | 2/111 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 36,858 | 32,418 (87.95%) | 40/143 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 284,077 | 264,257 (93.02%) | 1/676 | 0/643 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 180,126 | 171,237 (95.07%) | 8/181 | 0/53 | 1 |
| `exchange` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 55,010 | 50,345 (91.52%) | 127/283 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 111,830 | 100,047 (89.46%) | 0/421 | 0/416 | 0 |
| `risk` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 115,029 | 104,652 (90.98%) | 0/518 | 0/508 | 0 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 53,119 | 48,128 (90.60%) | 3/249 | 3/232 | 0 |
| `fees` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 39,544 | 35,994 (91.02%) | 73/158 | 0/149 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 27,806 | 27,085 (97.41%) | 111/129 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 46,994 | 45,964 (97.81%) | 123/141 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 42,979 | 39,035 (90.82%) | 1/158 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 124,790 | 118,029 (94.58%) | 24/417 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 135,086 | 126,089 (93.34%) | 0/310 | 0/289 | 0 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 12,166 | 10,678 (87.77%) | 2/79 | 2/77 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 45,593 | 44,825 (98.32%) | 41/168 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 14,404 | 13,146 (91.27%) | 2/24 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 32,845 | 32,264 (98.23%) | 24/53 | 24/29 | 0 |

## GitHub PRs merged in the last hour (3)

- `#11160` (2026-12-17T03:54:22Z): fix(research): read checks, inputs and pinned tables exactly in node115 twap cancel empty error handoff verify model
- `#11154` (2026-12-17T03:54:27Z): fix(research): read checks, inputs and pinned tables exactly in node115 storage read registration verify model
- `#11152` (2026-12-17T03:54:30Z): fix(research): read checks, inputs and pinned tables exactly in node115 startup file height composition verify model

## Recent commits on `origin/main`

- `7695d31bb RE-005 #115 action-wire encode voteL1Hash and voteAbciDigest with nested signature`
- `6708c2594 RE-012 #3921 #115 Info API: route vaultSummaries through the leader and time filters to JSON`
- `38afe5c54 RE-009 #115 storage #3910: trace exact scan through five complete writer bodies and 44 escaped byte boundaries`
- `1d50d1be2 RE-015 #115 constants match duration row collector with promotion and bulk construction`
- `5cc8b654b RE-010 #3914 #115 l1-shared consume pending removals and release reverse and nonce rows`
- `c46974238 RE-012 #3929: Make local hl-node serving kill-safe and sync it between processes`
- `42f0c1d3b Merge RE-004 #115 fees #3913 0x4506370 (592 B) and eight prior matches (3,814 B)`
- `1b7d6709a RE-004 #115 fees #3913 integrate reward iterator 0x4506370 (592 B) and eight prior matches (3,814 B)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `7695d31bb`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
