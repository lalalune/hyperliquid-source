# RE-001 · Node #115 hourly swarm progress review (2026-12-17)

Hourly binary-backed audit of Linux x86-64 node #115 reconstruction progress.
Sole target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

- **Snapshot timestamp:** `2026-12-17T11:12:55Z`
- **Audited `origin/main` revision:** [`264471c3d`](https://github.com/lalalune/hyperliquid-source/commit/264471c3dda5f247485dc58cb4a26000b654004c)
- **Swarm baseline revision:** [`c3d6659cd`](https://github.com/lalalune/hyperliquid-source/commit/c3d6659cd) (+3,750 commits since baseline; 213 commits in the last hour)
- **Active worker fleet:** 32/32 CLI workers active on claude across 16x32GB Boat xlarge boxes (4 fleets; OAuth auto-sync armed every 30m, 23/23 offline-clean)

## Overall milestones (honest vs registry)

| Measure | Value | Delta vs `c3d6659cd` | Notes |
| --- | ---: | ---: | --- |
| Honest project milestone estimate | **17/102 (16.67%, ≈17%)** | +7 | 16 build + 1 mapping gates supported by independent review (Dec 11/13 + Dec 17 offline built-gate audit); 0/9 delivery; 0/1 whole-ELF |
| Component gate registry (`progress.json`) | **69/92 (75.00%)** | +0 | 23/23 mapped, 23/23 built, 23/23 behavior, 0/23 identity; 0/23 complete components |
| Target `.text` bytes compared | **43,238,894 / 83,719,936 (51.64707%)** | +13,036,428 B | 99,476 relocation-qualified windows (+21,004) |
| Target `.text` bytes raw-equal | **41,994,753 / 83,719,936 (50.16100%)** | +12,258,120 B | 68,249/99,476 raw-equal windows (+9,043) |
| Whole-ELF bytes compared / raw-equal | **40.83146% / 39.65659%** | +13,036,428 B | Out of 105,896,032 whole-ELF bytes |
| First-party `.text` bytes compared | **7,607,874 / 83,719,936 (9.08729%)** | +5,750,265 B | 12,616 windows (+7,289); 3,947 raw-equal (+3,259) |
| First-party `.text` bytes raw-equal | **7,179,275 / 83,719,936 (8.57535%)** | +5,432,841 B | `progress.json` bodies: 3120 raw-equal (+3,108) / 7063 normalized-only |
| Indexed unwind starts matched | **99,463 / 135,313 (73.50587%)** | +21,004 | Unwind start addresses with a compared window |
| Unmatched extent-mismatch candidates | **16** | -16 | Receive zero byte-equality credit |
| GitHub open issues / open PRs | **23 / 0** | PRs -57 | 6 PRs merged in the last hour |

## Per-module breakdown (all 23 components)

Full-component byte and function denominators remain unmeasured; registered window totals do not measure total component size.

| Component | Supported gates | Registered gates | FP compared B | FP raw-equal B | FP raw/total wins | `progress.json` raw/norm bodies | Extent mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `foundation` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 3,157,074 | 2,986,350 (94.59%) | 245/3168 | 172/1353 | 0 |
| `serialization` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 41,873 | 41,170 (98.32%) | 91/149 | 82/48 | 0 |
| `storage` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 51,847 | 49,053 (94.61%) | 64/141 | 54/37 | 0 |
| `transport` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 62,629 | 60,534 (96.65%) | 86/140 | 77/29 | 7 |
| `consensus` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 191,440 | 180,180 (94.12%) | 117/638 | 116/235 | 0 |
| `node-runtime` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 87,385 | 82,956 (94.93%) | 139/374 | 34/120 | 2 |
| `abci` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 591,023 | 549,321 (92.94%) | 475/1631 | 470/1146 | 0 |
| `action-wire` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 877,765 | 806,197 (91.85%) | 468/1583 | 448/1781 | 0 |
| `action-dispatch` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 244,640 | 237,925 (97.26%) | 29/350 | 17/227 | 0 |
| `exchange` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 114,587 | 107,205 (93.56%) | 194/404 | 133/187 | 0 |
| `orderbook` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 143,377 | 135,129 (94.25%) | 224/476 | 166/298 | 0 |
| `risk` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 160,521 | 154,219 (96.07%) | 362/597 | 360/210 | 6 |
| `assets` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 133,665 | 124,138 (92.87%) | 111/400 | 3/338 | 0 |
| `fees` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 63,759 | 58,251 (91.36%) | 77/193 | 76/89 | 0 |
| `vaults` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 65,780 | 63,328 (96.27%) | 126/182 | 126/26 | 0 |
| `bridge` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 105,132 | 102,584 (97.58%) | 158/237 | 150/10 | 0 |
| `evm` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 458,655 | 433,370 (94.49%) | 148/263 | 144/58 | 0 |
| `staking` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 610,597 | 584,600 (95.74%) | 376/520 | 372/113 | 0 |
| `dex-registry` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 217,763 | 208,202 (95.61%) | 190/414 | 10/365 | 1 |
| `l1-shared` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 31,253 | 29,733 (95.14%) | 49/122 | 5/99 | 0 |
| `info-api` | 0/4 (0%) | 3/4 (75%, `MBB.`) | 94,485 | 89,050 (94.25%) | 65/357 | 56/250 | 0 |
| `evm-rpc` | 1/4 (25%) | 3/4 (75%, `MBB.`) | 69,027 | 62,247 (90.18%) | 110/230 | 6/41 | 0 |
| `constants` | 2/4 (50%) | 3/4 (75%, `MBB.`) | 33,597 | 33,533 (99.81%) | 43/47 | 43/3 | 0 |

## GitHub PRs merged in the last hour (6)

- `#11244` (2026-12-17T10:30:21Z): fix(optiontypeinfo-type2122-arm): parse map values with the shared 0x60c1190 model instead of refusing whitespace and nested braces
- `#11242` (2026-12-17T10:30:18Z): fix(byte-window-overlaps): unreadable registry or unknown revision is not a clean report
- `#11241` (2026-12-17T10:22:53Z): fix(register-census-delta): replace sharded prefix rows and refuse overlapping delta windows
- `#11240` (2026-12-17T10:34:19Z): fix(qword-insert-grow): validate and wrap the group refcount before mutating the group in the 0x5d9ee20 model
- `#11234` (2026-12-17T10:30:12Z): RE-002 #3929: match 292 node #115 dependency bodies across 94,321 bytes
- `#11231` (2026-12-17T10:34:15Z): fix(rvalue-string-concat): give heap concat result a real capacity in the 0x5d5ab60 model

## Recent commits on `origin/main`

- `264471c3dd staking: match global L1Map<[u8; 20], 120-byte two-map value>::entry 0x3cce350 (905 B) (#3928)`
- `5d603be7c6 RE-004 #3913: repair three #115 fee packet checks failing on main (0x3c18390 symbol hashes, rmp wave1 CLI, wave2 stake-delta path)`
- `5af2742980 RE-001 #115 foundation: match 268 L1Map library windows (128,586 B) from one library-crate probe`
- `07ccb94e59 RE-002 #3929: compare 880 Serde content-decoder functions in #115 (1,804,166 bytes)`
- `601064dfdd info-api: match the outer name-request future destructors 0x29edd80 and 0x29f1e70 (396 B, 0 differences outside relocations) (#3921)`
- `962ecaea96 l1-shared: MainAgent 0x3be8ff0 and ExtraAgent 0x3be97d0 serialize match outside relocation fields (#3914)`
- `729c952cbb Merge remote-tracking branch 'origin/main'`
- `4956379c72 evm-rpc: attribute jsonrpsee eth_sendRawTransaction module builder 0x17512c0 and its Methods drop chain; 0x174ec20 reproduced but already registered (node115-i3929-hse2-174ec20), no new window (#3922)`

## Packet files and verification

- `snapshot.json` — machine-readable snapshot for `264471c3d`
- `modules.tsv` — 23-component breakdown
- `history.tsv` — hourly progression log since swarm baseline `c3d6659cd`
- `MANIFEST.sha256` — SHA-256 digests verified by `make verify` (`tools/verify_packets.py`)
