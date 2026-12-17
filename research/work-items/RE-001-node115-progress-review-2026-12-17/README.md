# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T08:12:57Z`
- **Audited `origin/main` revision:** [`7f423a20b`](https://github.com/lalalune/hyperliquid-source/commit/7f423a20b90fc3a0a7623a3c80f9b8a83fa6932d)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+2,960 commits since baseline; 316 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; 23/23 components 100% offline-reproducible)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **36,828,240 / 83,719,936 (43.98981%)** | +6,625,774 B | 91,590 relocation-qualified windows (+13,118) |
| Target `.text` bytes raw-equal | **36,041,744 / 83,719,936 (43.05037%)** | +6,305,111 B | 66,910/91,590 raw-equal windows (+7,704) |
| Whole-ELF bytes compared / raw-equal | **34.77773% / 34.03503%** | +6,625,774 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **5,211,095 / 83,719,936 (6.22444%)** | +3,353,486 B | 11,400 windows (+6,073); 3,255 raw-equal (+2,567) |
| First-party `.text` bytes raw-equal | **4,919,851 / 83,719,936 (5.87656%)** | +3,173,417 B | `progress.json` bodies: 3094 raw-equal (+3,082) / 7077 normalized-only |
| Indexed unwind starts matched | **91,577 / 135,313 (67.67790%)** | +13,118 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **13** | -19 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 2** | PRs -55 | 5 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,337,247 | 1,284,735 (96.07%) | 175/1739 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 33,490 | 32,193 (96.13%) | 76/163 | 74/31 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 39,292 | 36,986 (94.13%) | 54/95 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 41,740 | 40,300 (96.55%) | 79/114 | 77/29 | 9 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 133,158 | 125,993 (94.62%) | 116/420 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 49,799 | 47,147 (94.67%) | 108/243 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 641,320 | 597,021 (93.09%) | 475/1816 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 1,111,589 | 1,022,420 (91.98%) | 448/2329 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 210,432 | 204,957 (97.40%) | 21/250 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 82,072 | 75,953 (92.54%) | 133/377 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 135,330 | 126,966 (93.82%) | 168/488 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 134,740 | 130,015 (96.49%) | 360/611 | 360/210 | 1 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 95,551 | 87,801 (91.89%) | 3/399 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 50,211 | 45,863 (91.34%) | 77/172 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 64,576 | 62,247 (96.39%) | 126/178 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 71,243 | 70,940 (99.57%) | 158/174 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 67,447 | 65,025 (96.41%) | 148/205 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 490,519 | 470,175 (95.85%) | 375/494 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 205,138 | 192,391 (93.79%) | 10/405 | 10/365 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 30,298 | 28,871 (95.29%) | 49/120 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 88,225 | 83,462 (94.60%) | 65/333 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 63,340 | 54,665 (86.30%) | 6/215 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 34,338 | 33,725 (98.21%) | 25/60 | 25/34 | 0 |

## GitHub PRs merged in the last hour (5)

- `#11210` (2026-12-17T07:45:58Z): fix(filter-policy): release the replaced control block in SharedSlot store/release
- `#11209` (2026-12-17T07:42:20Z): fix(provider-dispatch): release the old cipher when the registry dispatcher resets the slot
- `#11208` (2026-12-17T07:42:16Z): fix(lazy-cache): refuse a 25-31 byte X before the key copy in the 0x61bcde0 model
- `#11207` (2026-12-17T07:42:12Z): fix(keyed-lookup): release the auxiliary state when the payload callee raises in the 0x5d52660 model
- `#11206` (2026-12-17T07:42:07Z): fix(group-sum-getter): refuse a malformed out store target like the sibling getters

## Recent commits on `origin/main`

- `7f423a20b9 RE-001 #115: integrate Wave 7B verified packets (+173 FDEs/+74,916 B + 25 reloc upgrades) into sharded byte-windows`
- `4f3d9c94c2 RE-011: #115 fee history fails a range with any missing block (tag 9); its rows come from scan 0x2698000`
- `79f31e1d70 RE-005: Record that the 5-CGU build matching #115 0x41b1ac0 misses its caller 0x471c040 (241 B) and write_str callees (1,271/536 B) (review fix)`
- `87a799f209 staking: attribute window 0x37141b0 to the validator snapshot store (component staking, not action-wire) (#3912)`
- `64f5744c71 RE-007: Show #115 batch margin-table IDs reach the asset record unchecked: apply 0x2c43ef0 -> slot 0x64e7c20 -> 0x4477d00 stores the ID at record +0x18, ID 0 included`
- `0553831c96 risk: register 0x37c1480 per-asset notional fold as extent-mismatch candidate (675 vs 616 B, partial) (#3916)`
- `7977c8b3ae exchange: begin-block L1Map collect 0x2cfc3e0 relocation-qualified, 354 B, 1 new window (#3919)`
- `22e4a71758 RE-006 #115 orderbook: LevelDiffEvent insert/remove events carry Book.asset (record +0x28) instead of timestamp/sz; the 0x2b8 insert record has no other field (#3915)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `7f423a20b`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
