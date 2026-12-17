# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T06:22:48Z`
- **Audited `origin/main` revision:** [`d3ab9b8fd`](https://github.com/lalalune/hyperliquid-source/commit/d3ab9b8fd1ae83eac20979db82283fcf5ef1f572)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+2,329 commits since baseline; 297 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; pre-push mass-delete guard live on 104 repos)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **16/102 (15.69%, ≈16%)** | +6 | 15 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **32,976,392 / 83,719,936 (39.38894%)** | +2,773,926 B | 84,824 relocation-qualified windows (+6,352) |
| Target `.text` bytes raw-equal | **32,399,490 / 83,719,936 (38.69985%)** | +2,662,857 B | 63,898/84,824 raw-equal windows (+4,692) |
| Whole-ELF bytes compared / raw-equal | **31.14035% / 30.59557%** | +2,773,926 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **3,208,627 / 83,719,936 (3.83257%)** | +1,351,018 B | 8,072 windows (+2,745); 2,901 raw-equal (+2,213) |
| First-party `.text` bytes raw-equal | **3,024,662 / 83,719,936 (3.61283%)** | +1,278,228 B | `progress.json` bodies: 95 raw-equal (+83) / 4438 normalized-only |
| Indexed unwind starts matched | **84,811 / 135,313 (62.67764%)** | +6,352 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **14** | -18 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 2 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 707,850 | 666,420 (94.15%) | 169/1186 | 2/278 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 17,341 | 17,072 (98.45%) | 69/88 | 64/9 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 38,025 | 35,800 (94.15%) | 54/88 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 32,290 | 29,760 (92.16%) | 51/103 | 0/44 | 10 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 115,876 | 111,096 (95.87%) | 116/309 | 0/249 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 28,549 | 25,087 (87.87%) | 8/127 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 320,952 | 298,891 (93.13%) | 470/1099 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 683,765 | 633,871 (92.70%) | 448/1449 | 0/643 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 194,677 | 190,106 (97.65%) | 17/216 | 0/53 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 62,689 | 57,738 (92.10%) | 130/296 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 126,794 | 118,923 (93.79%) | 165/457 | 0/416 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 122,505 | 118,645 (96.85%) | 253/555 | 0/508 | 1 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 64,374 | 58,844 (91.41%) | 3/283 | 3/232 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 41,532 | 37,881 (91.21%) | 73/161 | 0/152 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 42,733 | 41,927 (98.11%) | 126/149 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 53,426 | 53,366 (99.89%) | 148/150 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 58,507 | 56,102 (95.89%) | 144/189 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 159,985 | 157,115 (98.21%) | 370/437 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 186,479 | 174,393 (93.52%) | 3/363 | 0/289 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 22,363 | 20,092 (89.84%) | 2/96 | 2/94 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 57,514 | 56,079 (97.50%) | 56/179 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 36,211 | 31,873 (88.02%) | 2/34 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,190 | 33,581 (98.22%) | 24/58 | 24/29 | 0 |

## GitHub PRs merged in the last hour (2)

- `#11182` (2026-12-17T05:24:49Z): fix(memtable-seek): length-prefix varint wraps at dword width, empty buffer raises ValueError
- `#11180` (2026-12-17T05:24:53Z): fix(buffer-grow): min_capacity(0) takes the failure transfer, not the table

## Recent commits on `origin/main`

- `d3ab9b8fd RE-009 #3923: register four verified #115 ABCI save and serialize windows (from #11149)`
- `67f89aa1e vaults: pin #115 rejection of a sub-account's own label (PR #11179)`
- `e0d16d8f0 abci: register CGU copies 0x2c7d5f0 and 0x5942870 of state data-path builder, relocation-qualified 293/293 each, 706 B (#3923)`
- `c8184aa18 RE-001: refresh evidence_sha256 pin(s) after 1aa5c00fc restoration (883700694)`
- `883700694 RE-001: restore 1aa5c00fc tree + 3-way merge 1,262 upgraded & 382 added windows wiped by 2b3694743`
- `3bb204dd0 RE-008 #3928: staking rewards skip jailed and inactive validators`
- `b0c0bbdb2 RE-001 #115: integrate 18 verified packets (+2,562 relocation upgrades, +7 new FDEs, +53,258 B) into sharded byte-windows`
- `38e6b2be1 RE-001 #115 restore 9df21ce207 teardown pytest and rwlock-delay-entry fixes reverted by 2b36947431`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `d3ab9b8fd`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
