# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T06:13:00Z`
- **Audited `origin/main` revision:** [`77a0d0f61`](https://github.com/lalalune/hyperliquid-source/commit/77a0d0f61134a6830bd5640a4344ff83661315a2)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+2,297 commits since baseline; 317 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **16/102 (15.69%, ≈16%)** | +6 | 15 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **32,811,929 / 83,719,936 (39.19249%)** | +2,609,463 B | 84,414 relocation-qualified windows (+5,942) |
| Target `.text` bytes raw-equal | **32,215,189 / 83,719,936 (38.47971%)** | +2,478,556 B | 62,422/84,414 raw-equal windows (+3,216) |
| Whole-ELF bytes compared / raw-equal | **30.98504% / 30.42153%** | +2,609,463 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **3,113,071 / 83,719,936 (3.71843%)** | +1,255,462 B | 7,935 windows (+2,608); 2,754 raw-equal (+2,066) |
| First-party `.text` bytes raw-equal | **2,930,644 / 83,719,936 (3.50053%)** | +1,184,210 B | `progress.json` bodies: 95 raw-equal (+83) / 4437 normalized-only |
| Indexed unwind starts matched | **84,401 / 135,313 (62.37464%)** | +5,942 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 1** | PRs -56 | 2 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 705,088 | 664,184 (94.20%) | 169/1177 | 2/278 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 16,881 | 16,599 (98.33%) | 64/84 | 64/9 | 0 |
| `storage` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 31,689 | 29,025 (91.59%) | 3/82 | 0/30 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 29,943 | 26,783 (89.45%) | 33/99 | 0/44 | 12 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 115,876 | 111,036 (95.82%) | 116/309 | 0/249 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 27,935 | 24,365 (87.22%) | 8/126 | 0/96 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 279,746 | 261,453 (93.46%) | 470/1029 | 0/100 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 682,812 | 632,420 (92.62%) | 391/1447 | 0/643 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 194,677 | 187,540 (96.33%) | 15/216 | 0/53 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 58,069 | 53,171 (91.57%) | 127/291 | 0/265 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 123,917 | 116,223 (93.79%) | 165/453 | 0/416 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 121,038 | 117,314 (96.92%) | 252/552 | 0/508 | 1 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 61,154 | 55,468 (90.70%) | 3/277 | 3/232 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 41,532 | 37,881 (91.21%) | 73/161 | 0/152 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 39,368 | 38,725 (98.37%) | 123/142 | 0/129 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 50,316 | 50,305 (99.98%) | 144/145 | 0/136 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 58,507 | 56,102 (95.89%) | 144/189 | 0/149 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 159,985 | 157,091 (98.19%) | 370/437 | 0/357 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 186,479 | 172,485 (92.50%) | 0/363 | 0/289 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 21,623 | 19,384 (89.65%) | 2/95 | 2/93 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 57,514 | 56,079 (97.50%) | 56/179 | 0/168 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 14,779 | 13,469 (91.14%) | 2/25 | 0/12 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,143 | 33,542 (98.24%) | 24/57 | 24/29 | 0 |

## GitHub PRs merged in the last hour (2)

- `#11182` (2026-12-17T05:24:49Z): fix(memtable-seek): length-prefix varint wraps at dword width, empty buffer raises ValueError
- `#11180` (2026-12-17T05:24:53Z): fix(buffer-grow): min_capacity(0) takes the failure transfer, not the table

## Recent commits on `origin/main`

- `77a0d0f61 Merge remote-tracking branch 'origin/main'`
- `a67261ed3 RE-002 #3929: add nine #115 dependency waves, 2,000 relocation placements and five exact Chrono bodies`
- `a3e0c9d98 action-wire: restore error-drop packet and 2 windows again after stale merge 78f39166a (#3912)`
- `e74625e43 action-wire: rayon JobResult/StackJob drops 0x36d45c0, 0x3d14070, 0x3cff390, 0x3f30f00 match outside relocations; register 4 windows (#3912)`
- `3822033db constants: localize per-CGU LazyLock force-closure copies used by STATIC_CONFIG consumers, partial (#3909)`
- `fa7418c64 feat(dex-registry): add Node #115 clearinghouses.rs dexreg_register CGU3 + dexreg_is_active (784 B, #3920)`
- `321662e5b RE-012 #3927: Rebuild the #115 hl_node.rs argument reader and wallet loader`
- `0843254f3 Merge remote-tracking branch 'origin/main'`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `77a0d0f61`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
