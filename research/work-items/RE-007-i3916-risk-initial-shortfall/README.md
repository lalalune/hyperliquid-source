# RE-007 node #115: close `UserState::initial_shortfall` extent mismatch (`0x3bebd70`, `898/898 B`)

- **Target:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Task:** `risk` (GitHub Issue `#3916`, `RE-007`)
- **Crate:** `src/node115-risk-initial-shortfall` (`0` external crates, `0` `crates.io` registry deps, `#![forbid(unsafe_code)]` in `margin/`)

## Result

Upgrades `node115-risk-available-margin-shortfall-3bebd70` (`0x3bebd70..0x3bec0f2`, `898 B`) from
`extent-mismatch` (`1,447 B` vs `898 B` in `RE-007-node115-risk-available-margin`) to a complete
**relocation-qualified** match (`risk` extent mismatches **`6 -> 5 mm`**):

- **Matched FDE:** `0x3bebd70..0x3bec0f2` (`898/898 B`, `225/225` instructions aligned at identical offsets)
- **Relocations:** `17` ELF relocations (`68 B`)
- **Non-relocation bytes:** `830/830 B` (`100.00%`, **`0` non-relocation byte diffs**)
- **Controls & Determinism:** `3/3` negative corruption controls rejected, `2×` clean empty-`CARGO_HOME` deterministic offline rebuilds bit-identical, `4/4` Rust unit tests PASS (`flat` + `tree` `L1Map`, cross + isolated healthy/underwater, `i64::MIN` saturation, overflow event reporting).

## Key Findings

1. `UserState::positions` (`rows::Positions` compiled with `codegen-units = 4`) keeps `BTreeMap::iter::next` (`0x37c5ba0`) outlined while inlining `VecDeque` iteration.
2. `Position::leverage` is loaded as `{ mode: u32, by: NonZeroU32, raw_usd: i64 }` before dividing `signed.unsigned_abs() / u64::from(by.get())`, sharing the single `div` across both cross and isolated paths.
3. The isolated addition `signed + raw_usd` uses a distinct saturating-add `Location` (`0x648ba50`) separate from `Signed::add_assign` (`0x64765b8`) and `Signed::sub_assign` (`0x64765a0`), with a shared `total -= req` tail and `if total == i64::MIN { i64::MAX } else { total.wrapping_neg().max(0) }` epilogue.
