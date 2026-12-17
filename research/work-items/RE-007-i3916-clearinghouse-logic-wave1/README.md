# RE-007-i3916-clearinghouse-logic-wave1: 8 Node #115 First-Party `risk` Business-Logic FDE Byte Matches

## Target & Provenance

- **Target binary**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`), size `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Issue / Component**: GitHub Issue `#3916` (`risk` — Clearinghouses and risk).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, zero external crate dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation).
- **Flags**:
  - `stubs.rs`: `rustc --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=no`
  - `main.rs`: `rustc --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj`
- **Verification**: `verify.py` compiles `stubs.rs` + `main.rs` fresh from source in two independent temporary directories (`--double-build`), verifies deterministic output, checks every target range against `work/index/node-115-fde.tsv`, checks zero overlap against `research/byte-windows.json`, verifies `0` non-relocation byte diffs via `tools/byte_progress.py::compare`, runs 4 negative/corruption controls (`--self-test`), and verifies full staged `byte_progress.load_coverage` with the delta applied.

## Summary

- **Matched FDEs**: `8` strictly disjoint first-party `risk` business-logic `.eh_frame` FDEs (`+2,035` bytes total).
- **Byte equality**: `1,754 / 2,035` raw-equal bytes (`86.19%`), `74` compiler-emitted ELF relocation slots (`296` relocation bytes), **`0` non-relocation byte differences**, `0` relaxations.
- **`risk` component impact**: `510 -> 518` windows, `112,145 -> 114,180` bytes (`+2,035` B). `identity` gate remains `false`.

## Matched FDEs

| Window ID | Target FDE Range | Size (B) | Raw-Equal (B) | Reloc Slots | Role / Provenance | Source SHA-256 (12) | Target SHA-256 (12) |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `node115-i3916-w1-risk-38b4e20` | `0x38b4e20..0x38b4f7a` | 346 | 330 | 4 | `MarginTable::first_tier` (`l1/src/clearinghouse/margin_table.rs:139:57`) | `db397a22de2c` | `d1ed9c9ce31e` |
| `node115-i3916-w1-risk-3c0f570` | `0x3c0f570..0x3c0f662` | 242 | 196 | 12 | `SpotClearinghouse::check_user_spot_balance` (`l1/src/spot_clearinghouse/cl_trait.rs`) | `b730576daf88` | `e6134c8fc673` |
| `node115-i3916-w1-risk-3c118e0` | `0x3c118e0..0x3c11a62` | 386 | 344 | 11 | `SpotClearinghouse::user_spot_entry_ntl` (`l1/src/spot_clearinghouse/cl_trait.rs`) | `c2408c69bd81` | `56252f9e2bce` |
| `node115-i3916-w1-risk-446bcd0` | `0x446bcd0..0x446bdcd` | 253 | 215 | 10 | `Clearinghouse::user_position_szi` copy 1 (`l1/src/clearinghouse/clearinghouse.rs`) | `609ed512e7a8` | `8f39c668452f` |
| `node115-i3916-w1-risk-4479470` | `0x4479470..0x4479585` | 277 | 218 | 15 | `Clearinghouse::user_available_margin_cross` (`l1/src/clearinghouse/clearinghouse.rs`) | `0a43fed3443a` | `20acf61cc5c2` |
| `node115-i3916-w1-risk-4483100` | `0x4483100..0x4483111` | 17 | 9 | 2 | `Clearinghouse::lit13_tail` (`l1/src/clearinghouse/clearinghouse.rs`) | `d2fcdc0177cc` | `f8eed6889063` |
| `node115-i3916-w1-risk-44895f0` | `0x44895f0..0x44896ed` | 253 | 217 | 10 | `Clearinghouse::user_position_szi` copy 2 (`l1/src/clearinghouse/clearinghouse.rs`) | `609ed512e7a8` | `ddfc05291c22` |
| `node115-i3916-w1-risk-448a370` | `0x448a370..0x448a475` | 261 | 225 | 10 | `Clearinghouse::user_position_field30` (`l1/src/clearinghouse/clearinghouse.rs`) | `736a94c7cc3a` | `fd7cf23504f9` |

## Established Layouts & Semantics

- **`SmallMap<K, V>`** (`32` bytes): `enum { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }` using `VecDeque::cap` niche (`neg; jno`) for tag discrimination, with pure-read lookup on `Small` and `BTreeMap` traversal on `Large`.
- **`MarginTable::first_tier` (`0x38b4e20`)**: Returns `&MarginTier32` (first tier of `tiers: SmallMap<u64, MarginTier32>`), panicking via `.expect("empty margin table")` (`margin_table.rs:139:57`) when empty.
- **`SpotClearinghouse` (`0x3c0f570`, `0x3c118e0`)**: Queries `user_states` (`IndexMap` at `+0x370`, empty `LazyLock` fallback) and `Balance24 { total, hold, entry_ntl }`; `check_user_spot_balance` checks `total >= min_bal` (returning `true` if `min_bal == 0`), and `user_spot_entry_ntl` reads `spot_meta.spot_universe` (`+0x10`), scales `entry_ntl` via `scale_wei`, and returns `0` when absent.
- **`Clearinghouse` (`0x446bcd0`, `0x4479470`, `0x4483100`, `0x44895f0`, `0x448a370`)**: Queries `user_states` (`IndexMap` at `+0x60`, empty `LazyLock` fallback) and `positions: SmallMap<usize, Position64>` (with non-inlined `BTreeMap<usize, Position64>` search `0x35be560`); extracts `Position64.szi` (`+0x10`, two identical ThinLTO copies at `0x446bcd0` and `0x44895f0`), `Position64.field_30` (`+0x30`, `0x448a370`), cross available margin (`0x4479470`), and the 17-byte `Clearinghouse` tail helper (`0x4483100`).

## Negative / Corruption Controls (`--self-test`)

1. **Non-relocation 1-bit flip**: Flipping 1 bit outside every relocation slot in `risk_mt_first_tier_346` (`0x38b4e20`) must fail `byte_progress.compare(..., relocs)["relocation_qualified"]`.
2. **Shifted target VA (+1 byte)**: Comparing `risk_mt_first_tier_346` against `0x38b4e21..0x38b4f7b` must fail `relocation_qualified`.
3. **Truncated relocation mask**: Dropping the first relocation entry from `risk_spot_check_min_bal_242` (`0x3c0f570`) must fail `relocation_qualified`.
4. **Wrong-function cross-match**: Comparing `risk_ch_user_pos_szi_253` against `0x448a370` (truncated to 253 B) must fail `relocation_qualified`.

## Verification Commands

```bash
cd research/work-items/RE-007-i3916-clearinghouse-logic-wave1 && sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-007-i3916-clearinghouse-logic-wave1/verify.py --double-build --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_risk_i3916_clearinghouse_logic_wave1_115.py
```

## Limitations & Remaining Gaps

- All 8 windows are relocation-qualified (unlinked compiler object code; 74 ELF relocation slots remain masked until independent relocation placement).
- This wave covers 8 first-party `risk` business-logic FDEs and does not close the full `risk` `identity` gate (which remains `false`).
