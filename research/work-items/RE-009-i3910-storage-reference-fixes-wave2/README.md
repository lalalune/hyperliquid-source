# RE-009 #3910 Wave 2: `table-entry` (5 windows 100%) and `evm-open` (`position` -> `location`)

Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read strictly as data and never executed.

## Summary

Closes **7 of 8** baseline diffs from
[RE-009-i3910-storage-reference-check/differences.tsv](../RE-009-i3910-storage-reference-check/differences.tsv)
across the `table-entry` (`0x3704880`, `0x3704e80`, `0x3704210`) and `evm-open` (`0x4524660`) storage windows, plus
three direct callee windows (`0x3d9e820`, `0x3d47d20`, `0x3d57fc0`):

- **7 windows (`6,874 B`), `198 / 199` non-cell references equal (`99.50%`, `+9` cell), `6 / 7` windows at `100.00%`**,
  `0` `position` diffs, `0` `callees` diffs, `bodies.bin` SHA-256
  `70c21fc3cd985c24bdeb4164e543c2319edb2385dd68e7b1480f9243d0a1f078`.

| Window | Size (B) | Role | Baseline (`reference-check`) | Wave 2 Result | Closed Diffs |
|---|---:|---|---|---|---|
| `0x3704880` | 1,523 | `table-entry` contract key `Entry::or_insert_with` | `41/42` (+3 cell) | **`42/42` (+3 cell) — 100.00%** | `+0x128` (`0x3d9e820` `Concat::concat`) |
| `0x3704e80` | 1,543 | `table-entry` account key `Entry::or_insert_with` | `41/42` (+3 cell) | **`42/42` (+3 cell) — 100.00%** | `+0x12e` (`0x3d9e820` `Concat::concat`) |
| `0x3704210` | 1,635 | `table-entry` slot key `Entry::or_insert_with` | `39/42` (+3 cell) | **`42/42` (+3 cell) — 100.00%** | `+0x11e`, `+0x1dd` (`0x3d47d20` `411 B`), `+0x159` (`0x3d9e820`) |
| `0x3d9e820` | 406 | `<[Vec<u8>] as alloc::slice::Concat<u8>>::concat` | — | **`9/9` — 100.00%** | Direct callee of all 3 `table-entry` windows & `0x3d47d20` |
| `0x3d47d20` | 411 | `Table<SlotKey>::row_prefix` | — | **`14/14` — 100.00%** | Direct callee of `0x3704210` (`408 B` -> exact `411 B`) |
| `0x4524660` | 1,147 | `OwnedHome::open` (`EvmState`) | `42/45` (`2` `position`, `1` `other`) | **`44/45` (`0` `position`, `1` `other`)** | `+0x346` (`db/src/rocks_db.rs:58:49`), `+0x399` (`db/src/owned_db_home.rs:72:37`) |
| `0x3d57fc0` | 209 | `drop_in_place<std::io::error::Error>` (`*mut Error` ABI) | — | **`5/5` — 100.00%** | Direct callee of `0x3d5ed10` (`+0x249`, `+0x1336`) |

## Root Causes Fixed

1. **`table-entry` (`0x3704880`, `0x3704e80`, `0x3704210`, `0x3d9e820`, `0x3d47d20`):**
   - In the original `RE-009-i3910-table-entry-count` build (`-Ccodegen-units=4` on `probe`), LLVM internalized
     `<[Vec<u8>] as alloc::slice::Concat<u8>>::concat` (`406 B`) and swapped `%rax`/`%rcx` in the `sret` writeback,
     leaving all three entry windows at `41/42` or `39/42` and `Table<SlotKey>::row_prefix` at `408 B` instead of `411 B`.
   - Building `table_lib` (`codegen-units = 16`) and `table_app` (`codegen-units = 5`) with Cargo's `#115` ThinLTO
     release profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`) and repo-vendored `rocksdb 0.21.0` +
     `tikv-jemallocator 0.6.0` preserves the `%rax` `sret` return in `0x3d9e820` (`9/9 = 100.00%`) and produces exact
     `411 B` `0x3d47d20` (`14/14 = 100.00%`), turning all three `table-entry` windows to `42/42` (+3 cell) = `100.00%`.
2. **`evm-open` (`0x4524660`, `0x3d57fc0`):**
   - Splitting `home.rs` into the exact `#115` crate/module layout `db/src/owned_db_home.rs` (`self.dirs[&shard]` at
     `72:37`) and `db/src/rocks_db.rs` (`DB::open(...).unwrap()` at `58:49`) converts both `position` diffs on
     `0x4524660` (`+0x346`, `+0x399`) into exact `location` matches.
   - Only one diff remains on `0x4524660`: `+0x223` (`0x3d5ed10`, `5,661 B` `rocksdb::DBCommon::open_cf`), which already
     matches `5,659 / 5,661` non-relocation bytes (`2` byte diffs at `+0x245` and `+0x1332`: `mov 0x20(%rsp), %rdi` vs
     `lea 0x20(%rsp), %rdi` because `open_cf` lands in its own `db` CGU where `drop_in_place<std::io::error::Error>` is
     ArgPromoted to `206 B`, whereas `reopen`'s CGU emits the exact `209 B` `*mut Error` ABI `0x3d57fc0`, matched here at
     `5/5 = 100.00%`).

## Verification & Controls

- **Offline build:** 100% repo-vendored crates via `[patch.crates-io]` (using pre-generated
  `src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/bindings-x86_64-unknown-linux-gnu.rs`), empty temporary `CARGO_HOME`,
  `rustc +1.95.0 --offline --locked`.
- **Rust unit tests (`5/5` PASS):** `table` (`3/3`: `Mode::tracking` partition, `Slot::bytes` big-endian encoding,
  `Part::suffix` boundary & malformed inputs) and `evm-cache` (`2/2`: `capacity(None/Some(0)/Some(4))` and overflow
  saturation at `1 << 54` / `usize::MAX`).
- **Compiled source negative controls (`3/3` rejected):** `ctl_threshold` (`SLOW = 5001`), `ctl_cgu4` (`codegen-units = 4`
  reproducing baseline `0x3d9e820` mismatch), `ctl_bad_line` (shifting `self.dirs[&shard]` off line `72` -> `position`).
- **Byte & record mutation controls (`4/4` rejected):** 1-bit unlinked body flip, mutated call destination VA, swapped
  class `other -> code`, and mutated panic location line (`72 -> 73`).

```sh
python3 -B research/work-items/RE-009-i3910-storage-reference-fixes-wave2/verify.py --self-test
python3 -B -m unittest tests/test_storage_i3910_reference_fixes_wave2_115.py
```
