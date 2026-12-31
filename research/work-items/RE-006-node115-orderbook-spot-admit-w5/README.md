# RE-006 Node #115: Orderbook Spot Order Admission Twins (`0x2894fa0`, `0x517af50`, `0x517c040`)

Clean-room Rust (`rustc 1.95.0`, edition 2021, `#![forbid(unsafe_code)]`, zero external crates,
zero extra LLVM context-compensation flags) reconstruction of three unregistered node `#115`
monomorphizations of `Exchange<A>::admit_spot_order` from
`research/work-items/RE-006-node115-orderbook-binary-inventory/open.tsv` (tracking issue `#3915`),
compared offline against read-only `artifacts/node/115/hl-node`
(SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
The captured binary is never executed.

## Scope & Results (Before -> After)

| Role | #115 FDE Interval | Bytes | Before | After Non-Reloc Match | Relocations | `.eh_frame` Unwind | LSDA |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| `spot-order-admit-noop-a` (`Exchange<NoopAux>`) | `0x2894fa0..0x28957ad` | 2,061 | Unregistered (`0 / 2,061`) | `1,977 / 1,977` (`0` fixed diffs) | `21 / 21` (`84 B`, all verified) | `equal` (`diffs=[]`, `80 B` FDE) | None (`0 B`) |
| `spot-order-admit-noop-b` (`Exchange<NoopAux>`) | `0x517af50..0x517b75d` | 2,061 | Unregistered (`0 / 2,061`) | `1,977 / 1,977` (`0` fixed diffs) | `21 / 21` (`84 B`, all verified) | `equal` (`diffs=[]`, `80 B` FDE) | None (`0 B`) |
| `spot-order-admit-live` (`Exchange<LiveAux>`) | `0x517c040..0x517c84d` | 2,061 | Unregistered (`0 / 2,061`) | `1,977 / 1,977` (`0` fixed diffs) | `21 / 21` (`84 B`, all verified) | `equal` (`diffs=[]`, `80 B` FDE) | None (`0 B`) |
| **Total** | **3 complete FDEs** | **6,183** | **`0 / 6,183`** | **`5,931 / 5,931` (`100.00%`)** | **`63 / 63` (`252 B`)** | **3 / 3 `equal`** | **3 / 3 none (`0 B`)** |

## Component & Ownership Notes

- All three intervals are listed in `RE-006-node115-orderbook-binary-inventory/open.tsv`
  (`1,848` listed `orderbook` functions in `measure.json`, of which `87` functions / `329,258 B`
  had `compare_state == "none"` and `144` had `unwind == "no verdict"` at inventory time; these
  three rows are listed as `spot order admission: wire price and size to a book order, wrapped in
  the registered order admission error`), and all three are registered under `"component": "orderbook"`.
- `0x2894fa0` and `0x517af50` are the zero-sized `NoopAux` instantiations (`spot_clearinghouse` at
  `+0x80`, `asset_map` at `+0x7c0`, `spot_books` at `+0x3ad8`, `max_px_ratio` at `+0x4220`);
  `0x517c040` is the `0xb70`-byte `LiveAux` instantiation (`spot_clearinghouse` at `+0x80`,
  `asset_map` at `+0x1330`, `spot_books` at `+0x4648`, `max_px_ratio` at `+0x4d90`).
- All `63` unlinked RELA slots in `bodies.bin` are `00000000`, and every resolved `#115`
  destination is verified by `verify.py`:
  - `18` GOT calls (`6` per twin, `R_X86_64_GOTPCREL` -> `.got` `R_X86_64_RELATIVE` -> `.text` FDEs:
    `parse_outer_asset` `0x46aac00`, `user_is_restricted` `0x421a3c0`, `spot_ref_px` `0x3c11570`,
    `quote_balance_mode` `0x3c0f670`, `get_balance_info` `0x3c11b90`, `validate_px` `0x3c0f840`).
  - `36` direct calls (`12` per twin, `R_X86_64_PLT32` -> `.text` FDEs: `wire_to_px`, `wire_to_sz`,
    `validate_order`, `tick_sz`, `spot_asset_idx`, `apply_slippage`, `check_balance`,
    `market_status`, `map_book_err`).
  - `9` `.rodata` PC32 references (`3` per twin): IEEE-754 `1e8` (`0x458cd0`) and `0.1` (`0x4593e0`)
    exact in both `#115` and candidate `.rodata`, plus each twin's 5-entry `i32` relative `Tif`
    jump table (`0x5fbd88`, `0x91d1d8`, `0x91d200`) resolving to `va + (+0x26a, +0x41d, +0x26a,
    +0x41d, +0x4bc)` in both `#115` and candidate `.rodata`.

## Build Recipe

```sh
(cd research/work-items/RE-006-node115-orderbook-spot-admit-w5/harness && \
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 \
  CARGO_TARGET_DIR="$(mktemp -d)" OBJECTS="$(mktemp -d)" \
  RUSTFLAGS="-Clinker=$PWD/collect-objects.sh" \
  cargo +1.95.0 build --release --offline --locked -j 2 --target x86_64-unknown-linux-gnu)
```

- Standard workspace profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
  `codegen-units = 16`), with no `-import-instr-limit` or other LLVM context-compensation flags.
- Two independent clean offline builds (`CARGO_INCREMENTAL=0`) produce `26 / 26` byte-identical `.rcgu.o`
  objects and reproduce `bodies.bin` and `census.json` byte-for-byte.

## Verification

```sh
(cd research/work-items/RE-006-node115-orderbook-spot-admit-w5 && sha256sum -c MANIFEST.sha256)
(cd research/work-items/RE-006-node115-orderbook-spot-admit-w5/harness && \
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$(mktemp -d)" \
  cargo +1.95.0 test --offline --locked -j 2)
.venv/bin/python3 -B research/work-items/RE-006-node115-orderbook-spot-admit-w5/verify.py --rebuild --self-test
.venv/bin/python3 -B -m unittest -v tests/test_orderbook_spot_admit_w5_115.py
```

## Limits & Gate Status

- Only the three listed FDEs (`6,183 B` total) are claimed; callee stubs (`parse_outer_asset`,
  `user_is_restricted`, `spot_ref_px`, `quote_balance_mode`, `get_balance_info`, `validate_px`,
  `wire_to_px`, `wire_to_sz`, `validate_order`, `tick_sz`, `spot_asset_idx`, `apply_slippage`,
  `check_balance`, `market_status`, `map_book_err`) and stand-in layout padding are harness
  scaffolding, not whole-module or whole-node equivalence.
- `research/progress.json` is unchanged. **No gate change.**
