# RE-010: Node #115 `action-dispatch` Router Handler Compiled-Byte FDE Matches

## Scope & Target

- **Target binary**: `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component**: `action-dispatch` (first-party `Exchange` action-dispatch admission & delegation wrappers directly invoked by `central_action_router@0x2bda7c0..0x2bdb225`).
- **Build profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, edition `2021`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]` across all 5 Rust source files:
  - Locked offline Cargo workspace `harness/` (`eq_lib` cross-crate key-equality trait + `ad_val_ref` + `ad_res_unit`), pinning `indexmap = "=2.5.0"` and `tikv-jemallocator = "=0.6.0"` (100% permissive SPDX licenses verified in `licenses.json`).

## Verified Disjoint First-Party `action-dispatch` FDE Matches (19 windows / 20,712 B)

All **19** windows are strictly first-party `action-dispatch` handler FDEs (`0` `core::`/`alloc::`/`std::`/third-party attribution, `0` `drop_in_place`), **100.00% relocation-qualified** via `tools/byte_progress.compare` (`0` non-relocation byte diffs, `0` GOTPCRELX/TLS relaxations, standard 4-byte `PC32`/`PLT32`/`GOTPCREL` relocations only), **19,720 / 20,712 = 95.21% raw-equal**, exact in `work/index/node-115-fde.tsv`, directly targeted by `central_action_router@0x2bda7c0..0x2bdb225`, verified on all 5 independent binary anchors (`alias_override@0x2a8ab70`, `check1@0x2c202b0`, `check2@0x2c206b0`, prior-key reject word `0x0120`, action-success tag `0x01a2`), and strictly disjoint internally, against live `research/byte-windows.json`, and across every sibling compiled-byte / census packet across all VA key spellings:

### Handler Family Breakdown

| Family | Crate / Symbol | FDE Count | Size / FDE | Total Bytes | Raw-Equal Bytes | Behavior Reconstructed |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `e2b_1087` | `ad_val_ref::e2b_1087` | 10 | 1,087 B | 10,870 B | 10,346 B (95.18%) | Alias override -> `IndexMap<User, User>` lookup -> `prior_keys` check (`0x120`) -> `check1`/`check2` -> by-value `User` sink |
| `e2b_1061` | `ad_val_ref::e2b_1061` | 6 | 1,061 B | 6,366 B | 6,053 B (95.08%) | Same admission preamble -> by-reference `&User` sink |
| `e2b_1217` | `ad_res_unit::e2b_1217` | 2 | 1,217 B | 2,434 B | 2,327 B (95.60%) | Same admission preamble -> `Result<(), ActionError>` sink mapped to unit `Ok` / `Err` |
| `e2b_1042` | `ad_res_unit::e2b_1042` | 1 | 1,042 B | 1,042 B | 994 B (95.39%) | Same admission preamble (`arg_shape = none`, arm 0 / tag `0x86`) -> direct unit `Ok` return |
| **Total** | **2 binaries / 4 symbols** | **19** | — | **20,712 B** | **19,720 B (95.21%)** | **All 19/19 `0` non-reloc diffs, `0` relaxations** |

### Window Inventory

| # | Arm / Tag | Window ID | Node #115 FDE | Bytes | Raw-Equal | Relocs | Family |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| 1 | `0 / 0x86` | `node115-action-dispatch-logic-arm00-unit-ok` | `0x2c11290..0x2c116a2` | 1,042 | 994 (95.4%) | 13 | `e2b_1042` |
| 2 | `1 / 0x87` | `node115-action-dispatch-logic-arm01-val-sink` | `0x2c05c70..0x2c060af` | 1,087 | 1,034 (95.1%) | 14 | `e2b_1087` |
| 3 | `6 / 0x8c` | `node115-action-dispatch-logic-arm06-val-sink` | `0x2c182b0..0x2c186ef` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 4 | `8 / 0x8e` | `node115-action-dispatch-logic-arm08-val-sink` | `0x2c1c240..0x2c1c67f` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 5 | `21 / 0x9b` | `node115-action-dispatch-logic-arm21-val-sink` | `0x2c13570..0x2c139af` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 6 | `25 / 0x9f` | `node115-action-dispatch-logic-arm25-val-sink` | `0x2c1aee0..0x2c1b31f` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 7 | `27 / 0xa1` | `node115-action-dispatch-logic-arm27-val-sink` | `0x2c0e9a0..0x2c0eddf` | 1,087 | 1,033 (95.0%) | 14 | `e2b_1087` |
| 8 | `45 / 0xb3` | `node115-action-dispatch-logic-arm45-val-sink` | `0x2c14de0..0x2c1521f` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 9 | `55 / 0xbd` | `node115-action-dispatch-logic-arm55-val-sink` | `0x2c15220..0x2c1565f` | 1,087 | 1,036 (95.3%) | 14 | `e2b_1087` |
| 10 | `80 / 0xd6` | `node115-action-dispatch-logic-arm80-val-sink` | `0x2c16020..0x2c1645f` | 1,087 | 1,035 (95.2%) | 14 | `e2b_1087` |
| 11 | `84 / 0xda` | `node115-action-dispatch-logic-arm84-val-sink` | `0x2c05370..0x2c057af` | 1,087 | 1,033 (95.0%) | 14 | `e2b_1087` |
| 12 | `9 / 0x8f` | `node115-action-dispatch-logic-arm09-ref-sink` | `0x2c08ad0..0x2c08ef5` | 1,061 | 1,007 (94.9%) | 14 | `e2b_1061` |
| 13 | `49 / 0xb7` | `node115-action-dispatch-logic-arm49-ref-sink` | `0x2c1f910..0x2c1fd35` | 1,061 | 1,011 (95.3%) | 14 | `e2b_1061` |
| 14 | `83 / 0xd9` | `node115-action-dispatch-logic-arm83-ref-sink` | `0x2c0d630..0x2c0da55` | 1,061 | 1,007 (94.9%) | 14 | `e2b_1061` |
| 15 | `85 / 0xdb` | `node115-action-dispatch-logic-arm85-ref-sink` | `0x2c149b0..0x2c14dd5` | 1,061 | 1,010 (95.2%) | 14 | `e2b_1061` |
| 16 | `86 / 0xdc` | `node115-action-dispatch-logic-arm86-ref-sink` | `0x2c16eb0..0x2c172d5` | 1,061 | 1,009 (95.1%) | 14 | `e2b_1061` |
| 17 | `87 / 0xdd` | `node115-action-dispatch-logic-arm87-ref-sink` | `0x2c19610..0x2c19a35` | 1,061 | 1,009 (95.1%) | 14 | `e2b_1061` |
| 18 | `47 / 0xb5` | `node115-action-dispatch-logic-arm47-res-unit-sink` | `0x2c08130..0x2c085f1` | 1,217 | 1,163 (95.6%) | 14 | `e2b_1217` |
| 19 | `74 / 0xd0` | `node115-action-dispatch-logic-arm74-res-unit-sink` | `0x2c07260..0x2c07721` | 1,217 | 1,164 (95.6%) | 14 | `e2b_1217` |

## Honest Scope & Limitations

- These 19 FDEs establish compiled-byte equivalence for 19 of the 92 `central_action_router` handler wrappers only; they do **not** claim whole-component `action-dispatch` byte identity (`identity` remains `false`).
- The captured node #115 binary was inspected statically and was never executed or emulated.
- `research/byte-windows.json` and `research/progress.json` are untouched by this packet (consolidation-ready under prefix `node115-action-dispatch-logic-*`).

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=4 python3 research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/verify.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_dispatch_logic_byte_matches_115 -v
(cd research/work-items/RE-010-node115-action-dispatch-logic-byte-matches && sha256sum -c MANIFEST.sha256)
```
