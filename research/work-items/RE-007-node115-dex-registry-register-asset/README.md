# RE-007-node115-dex-registry-register-asset

- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032 B`)
- **Issue / Component:** `#3920` (`dex-registry`)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, offline `--locked` with empty `CARGO_HOME`, `0` `crates.io` registry entries in `probe/Cargo.lock`, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`, vendored `tikv-jemallocator 0.6.0`
- **Coverage delta:** **+5 previously unregistered `#115` `.eh_frame` FDEs** (`+2320 B` total: `+4` first-party `dex-registry` FDEs / `+2116 B` + `+1` directly-called `rust-core` FDE / `+204 B` raw-equal; `2123` raw-equal B, `204` ELF reloc B, `0` non-relocation byte diffs, `6/6` negative controls rejected, `2x` deterministic offline rebuild).

## Matched `#115` `.eh_frame` FDEs

| Window ID | `#115` FDE range | Bytes | Raw-eq B | Reloc B | Component | Compiled symbol |
|---|---|---:|---:|---:|---|---|
| `node115-fp-dexreg-register-asset-446bf60` | `0x446bf60..0x446c1fa` | 666 | 635 | 32 | `dex-registry` | `_ZN21dexreg_register_asset21dexreg_register_asset` |
| `node115-fp-dexreg-validate-register-asset-447d760` | `0x447d760..0x447db37` | 983 | 877 | 108 | `dex-registry` | `_ZN21dexreg_register_asset30dexreg_validate_register_asset` |
| `node115-fp-dexreg-clone-item-38b4cb0` | `0x38b4cb0..0x38b4e11` | 353 | 315 | 40 | `dex-registry` | `_ZN21dexreg_register_asset17dexreg_clone_item` |
| `node115-fp-dexreg-push-book-3f10940` | `0x3f10940..0x3f109b2` | 114 | 92 | 24 | `dex-registry` | `_ZN21dexreg_register_asset16dexreg_push_book` |
| `node115-dep-rust-core-chars-try-fold-44e59d0` | `0x44e59d0..0x44e5a9c` | 204 | 204 | 0 | `foundation` (`rust-core`) | `_ZN4core4iter6traits8iterator8Iterator8try_fold` |

## Key `#115` Findings

1. **`Clearinghouse::register_asset` (`0x446bf60..0x446c1fa`, `666 B`):** Calls inner registration, inserts the returned asset index into `hip3.assets_at_oi_cap` (`BTreeSet<usize>`), pushes an `OracleEntry` (with `DEFAULT_TIME` static loaded via cross-CGU `[rip+OFF]`) at `asset % 10000` via `Oracles::push_checked`, and optionally inserts into `hip3.ss.asset_map`.
2. **`Clearinghouse::validate_register_asset` (`0x447d760..0x447db37`, `983 B`):** Branches on `if let MainOrHip3::Hip3(hip3) = &ch.meta`; `Main` enforces `n_assets <= 9999` (`L1Error` tag `0x155`), while `Hip3` enforces `MAX_PERPS = [15, 100, 100, 150][chain]` (`0x4575a0`), cross-margin policy (`"cross margin not supported"`), `format!("{}:", hip3.schema.name)`, cross-crate ThinLTO-inlined `UnvalidatedString::validate_ref` (`<= 100` bytes, `0x158`), `strip_prefix` (`0x156`), `1..=9` suffix length check (`format!("asset name must be between 1 and {max_len} characters")`), ASCII uppercase/digit check (`0x44e59d0`), and optional HIP-3 star asset lookup.
3. **`dexreg_clone_item` (`0x38b4cb0..0x38b4e11`, `353 B`):** Clones `(&str, &L1Map<usize, u64>, u64)` into owned `(String, L1Map<usize, u64>, u64)`.
4. **`PerpDex::push_book` (`0x3f10940..0x3f109b2`, `114 B`):** Appends a `0x120`-byte `Book` constructed by `make_book` to `PerpDex.books`.
5. **`Iterator::try_fold` on `core::str::Chars` (`0x44e59d0..0x44e5a9c`, `204/204 B` raw-equal):** Directly called by `0x447d760` at `0x447d9a6` for the `!(c.is_ascii_uppercase() || c.is_ascii_digit())` predicate.

## Reproduce

```bash
python3 research/work-items/RE-007-node115-dex-registry-register-asset/rebuild.py --self-test
python3 -m unittest tests/test_dex_registry_register_asset_115.py
```
