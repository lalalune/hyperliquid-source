# RE-001 · Node #115 hourly swarm progress review (2026-12-25)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-25T07:51:19Z`
- **Audited `origin/main` revision:** [`598580077`](https://github.com/lalalune/hyperliquid-source/commit/598580077a1e156df136e4258e8ba144325a01d2)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+37,208 commits since baseline; 266 commits in the last hour)
- **Active worker fleet:** Dec 25 07:50 UTC: 16/16 32GB Boat boxes LIVE & health=ok (32/32 tmux claude workers LIVE across fleet-core, fleet-trading, fleet-chain, fleet-delivery 8/8 each; OAUTH_OK_DEC25 valid ~11:25Z, TTLs +24h, 23-104G free; wallet $-79.95 depleted/grace; data-coverage sharded 598580077a)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **64/102 (62.75%, ≈63%)** | +54 | 23 build + 18 mapping + 18 behavior + 2 identity gates + 3/9 delivery (RR-05, RR-06, RR-07; +RR-11 conditional) supported by independent review (Dec 11/13 + Dec 17 verifier audits); 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **71/92 (77.17%)** | +2 | 23/23 mapped, 23/23 built, 23/23 behavior, 2/23 identity; 2/23 complete components |
| Target `.text` bytes compared | **77,486,580 / 83,719,936 (92.55451%)** | +47,284,114 B | 133,703 relocation-qualified windows (+55,231) |
| Target `.text` bytes raw-equal | **74,299,018 / 83,719,936 (88.74710%)** | +44,562,385 B | 71,825/133,703 raw-equal windows (+12,619) |
| Whole-ELF bytes compared / raw-equal | **95,962,380 (90.61943%) / 92,774,818 (87.60934%)** | +65,759,914 B | `.text` + 18,475,800 B data (176,234 data windows) out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **24,480,771 / 83,719,936 (29.24127%)** | +22,623,162 B | 25,748 windows (+20,421); 5,429 raw-equal (+4,741) |
| First-party `.text` bytes raw-equal | **23,126,711 / 83,719,936 (27.62390%)** | +21,380,277 B | `progress.json` bodies: 4593 raw-equal (+4,581) / 17272 normalized-only |
| Indexed unwind starts matched | **133,685 / 135,313 (98.79686%)** | +55,226 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **53** | +21 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **38 / 96** | PRs +39 | 87 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 4,823,490 | 4,556,658 (94.47%) | 272/6513 | 281/5454 | 12 |
| `serialization` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 101,429 | 101,429 (100.00%) | 192/192 | 192/0 | 0 |
| `storage` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 115,773 | 115,730 (99.96%) | 143/145 | 41/85 | 0 |
| `transport` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 150,098 | 142,884 (95.19%) | 85/246 | 85/156 | 0 |
| `consensus` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 367,654 | 338,407 (92.04%) | 181/763 | 180/560 | 1 |
| `node-runtime` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 590,400 | 547,885 (92.80%) | 195/827 | 194/499 | 3 |
| `abci` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,117,365 | 1,054,893 (94.41%) | 533/2407 | 502/1566 | 1 |
| `action-wire` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 4,739,058 | 4,401,240 (92.87%) | 1107/4639 | 999/3598 | 1 |
| `action-dispatch` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 721,314 | 704,975 (97.73%) | 37/726 | 37/673 | 1 |
| `exchange` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 2,243,921 | 2,132,179 (95.02%) | 283/1189 | 222/354 | 0 |
| `orderbook` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 2,087,815 | 2,012,571 (96.40%) | 727/1662 | 224/663 | 17 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 786,100 | 738,241 (93.91%) | 358/994 | 364/404 | 3 |
| `assets` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,045,149 | 976,999 (93.48%) | 132/1014 | 112/466 | 8 |
| `fees` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 459,570 | 429,258 (93.40%) | 77/430 | 77/342 | 0 |
| `vaults` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 355,138 | 349,191 (98.33%) | 187/234 | 187/43 | 0 |
| `bridge` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 403,816 | 384,404 (95.19%) | 135/370 | 135/236 | 0 |
| `evm` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,039,243 | 979,319 (94.23%) | 167/619 | 160/215 | 3 |
| `staking` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 1,106,994 | 1,057,747 (95.55%) | 257/728 | 252/439 | 0 |
| `dex-registry` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 738,682 | 695,420 (94.14%) | 146/606 | 146/434 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 866,709 | 826,972 (95.42%) | 51/573 | 43/420 | 1 |
| `info-api` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 339,725 | 319,251 (93.97%) | 113/628 | 109/480 | 1 |
| `evm-rpc` | 3/4 (75%) | 3/4 (75%, `MBB.`) | 234,011 | 214,542 (91.68%) | 13/185 | 13/165 | 0 |
| `constants` | 4/4 (100%) | 4/4 (100%, `MBBI`) | 47,317 | 46,516 (98.31%) | 38/58 | 38/20 | 0 |

## GitHub PRs merged in the last hour (87)

- `#20066` (2026-12-25T07:29:30Z): fix(staking-admission-gate,bridge-eth-event-wire): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20065` (2026-12-25T07:29:24Z): fix(re004-action-dispatch,re19-json-number-tail): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20064` (2026-12-25T07:28:39Z): fix(vault-base-conversion,ripemd160-precompile): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20063` (2026-12-25T07:28:34Z): fix(vault-withdraw-gate,quantities-price-map): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20061` (2026-12-25T07:28:29Z): fix(evm-blake2f-compress,transport-peer-json): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20058` (2026-12-25T07:28:23Z): fix(re008-listener-chan,action-timed-router): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20056` (2026-12-25T07:25:58Z): fix(vault-amount-helper,fees-credit-caller): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20053` (2026-12-25T07:25:38Z): fix(risk-position-ratio,quantities-dispatch): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20050` (2026-12-25T07:24:48Z): fix(evm-keccak-ripemd,order-price-shape): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders
- `#20048` (2026-12-25T07:24:22Z): fix(prune-user-states,staking-listed-set): 16-bit TEST/IMUL immediates are two bytes in the x86-64 decoders

## Recent commits on `origin/main`

- `598580077a RE-001 #3929: shard data-coverage.json into 50k-row chunks and summarize data windows in PROGRESS.md`
- `6c24e97130 Merge remote-tracking branch 'origin/main' into staking-3928-land-b`
- `dc913731f9 hl-node #3929 RR-06: pass cum_ledger moves to vaults.run in CoreWriter action 2`
- `1b725f1a66 Merge remote-tracking branch 'origin/main'`
- `39ba5ad781 RE-011 #3922: eth_syncing and eth_maxPriorityFeePerGas are constant replies on #115`
- `55b1ed95fb RE-001 #11362: binary audit of all 286 label-and-component-disagree windows (10 mislabels proved, Slice 2 w2)`
- `aa199a7210 RE-001 #11362: resolve upper-VA (>=0x4000000) unowned and multi-owned FDEs (Slice 2 w2)`
- `ade514c595 RE-012 Part of #11358 #3929: refresh reproducible Linux/amd64 Docker acceptance (3-shard RocksDB, thin-LTO/strip, 2 MiB EVM cap, visor_abci_state, HEALTHCHECK)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `598580077`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
