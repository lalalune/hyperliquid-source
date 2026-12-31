# RE-006 #3915 · Orderbook `Pair::emap_ref` flip-user collector and spot TWAP slice reply twins (`+4,468 B`)

Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Scope**: Three strictly unregistered first-party `orderbook` (`RE-006 #3915`) complete `.eh_frame` FDEs rebuilt offline with stock `rustc 1.95.0` ThinLTO and zero external crates (`Cargo.lock` has `0` `registry+` entries). No gate change (`research/progress.json` unchanged).

| FDE | Bytes | Relocs | Raw-equal | Non-reloc exact | Unwind (`.eh_frame`/LSDA) | Role |
|---|---:|---:|---:|---:|---|---|
| `0x22f6d50..0x22f71d2` | 1,154 | 12 | 1,108 | 1,106 / 1,106 (0 diffs) | `padding` (`DW_CFA_nop` pad only, no LSDA) | `Pair::emap_ref` perpetual matching sign-flip user collector |
| `0x5a124d0..0x5a12b49` | 1,657 | 30 | 1,560 | 1,537 / 1,537 (0 diffs) | `equal` (exact CFA/CIE/personality/LSDA) | Spot TWAP slice reply, first copy calling `0x5a13f70` |
| `0x5a12b50..0x5a131c9` | 1,657 | 30 | 1,560 | 1,537 / 1,537 (0 diffs) | `equal` (exact CFA/CIE/personality/LSDA) | Spot TWAP slice reply, second copy calling `0x5a14c30` |
| **Total** | **4,468** | **72** | **4,228** | **4,180 / 4,180 (0 diffs)** | **3 / 3 verified** | **3 unregistered first-party `orderbook` FDEs** |

## Findings

1. **`0x22f6d50..0x22f71d2` (`1,154 B`)**: Monomorphization of `book::Pair::emap_ref` over `Pair<WalkSide>` in the perpetual matching path. For `Side::Bid` (`+trade.sz`) and `Side::Ask` (`-trade.sz`), converts `Sz` to signed `Szi` (`l1/src/qtys/mod.rs:848:1`), adds via `Szi::sat_add` (`l1/src/qtys/impl_sz.rs:39:1` reporting overflow to `0x4524e40`), tests whether the non-zero position flipped sign via a three-state direction enum (`Pos`/`Neg`/`Zero`), and inserts `ws.user` into `BTreeSet<User>` (calling `memcmp` via GOT `0x64dfb50` and out-of-line `VacantEntry::insert_entry` `0x26dc590`).
2. **`0x5a124d0..0x5a12b49` (`1,657 B`) and `0x5a12b50..0x5a131c9` (`1,657 B`)**: The two unregistered spot TWAP slice reply copies (`RE-006 open.tsv` leads) sandwiched between the registered perpetual copies `0x5a11d90` and `0x5a131d0`. Both share identical machine code outside relocations and differ solely in which already-registered spot TWAP step copy they call at `+0x27e` (`0x5a13f70` vs `0x5a14c30` in `research/byte-windows/consensus-evm-alt-w3.json`). Both `Wide` and `State` place `time` at `+0x60` and `spot` (`SpotMeta`) at `+0x90`, and a pure-std 12-byte niche-bearing `Time` struct reproduces the exact `chrono::NaiveDateTime` layout without pulling in any external crate.

## Build Devices and Provenance

- **Pure-std library crates**: `harness/base`, `harness/book`, `harness/l1_flip`, and `harness/l1_twap` are all `#![forbid(unsafe_code)]` with zero external dependencies (`Cargo.lock` has `0` `registry+` entries).
- **Allocator stand-in (`harness/jem/src/lib.rs`)**: Minimal `GlobalAlloc` stand-in routing `_rjem_malloc` / `_rjem_mallocx` / `_rjem_calloc` / `_rjem_realloc` / `_rjem_rallocx` / `_rjem_sdallocx`, adapted from `tikv-jemallocator` 0.6.0 (MIT OR Apache-2.0, see `src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT`). Used only by the `flip_probe` and `twap_probe` `cdylib` crates compiled with `-C linker=true` and never executed.
- **Line-number padding**: Blank lines in `l1_flip/src/qtys/mod.rs` (848:1), `l1_flip/src/qtys/impl_sz.rs` (39:1), and `l1_twap/src/qtys/mod.rs` (831:1, 833:1) align `#[track_caller]` panic/report `Location` metadata to node `#115`.
- **Codegen-unit settings**: `book` (`codegen-units = 5`), `l1_flip` (`codegen-units = 256`), and `l1_twap` (`codegen-units = 16`) keep `L1Map::entry`, `Entry::or_default`, and `drop_in_place::<Fault>` in separate codegen units from their callers as in node `#115`.

## Registry Delta

- `research/byte-windows.json`: `"shards"` `2,091 -> 2,092` (added `research/byte-windows/node115-orderbook-twins-w6b.json`), `"evidence_sha256"` `16,860 -> 16,863` (pinned shard, `bodies.bin`, and `census.json`; zero upstream entries altered).
- Overlap check: `0` overlaps across all `2,091` registered shards (`129,351` node `#115` windows across all `2,093` shard files in base).

## Verification Commands

All commands run strictly offline from the repository root without modifying the working tree or executing `artifacts/node/115/hl-node`:

```sh
.venv/bin/python3 -B research/work-items/RE-006-node115-orderbook-twins-w6b/verify.py --self-test
.venv/bin/python3 -B research/work-items/RE-006-node115-orderbook-twins-w6b/verify.py --rebuild --self-test
.venv/bin/python3 -B -m unittest -v tests/test_orderbook_twins_w6b_115.py
CARGO_TARGET_DIR="$(mktemp -d)" cargo +1.95.0 test --manifest-path research/work-items/RE-006-node115-orderbook-twins-w6b/harness/Cargo.toml --offline --locked -j 2 -p base -p book -p l1_flip -p l1_twap
```

## Limits

- `bodies.bin` stores unlinked compiler section bytes (`00000000` in all 72 4-byte RELA fields); linker relocation placement is verified statically against `#115`, not executed.
- `WalkSide`, `Trade`, `Wide`, `State`, `SpotMeta`, `Fault`, `base::report`, and `advance_spot*` are minimal layout-verified stand-ins reproducing the target functions and their calling contracts; only the 3 registered FDEs are claimed.
- `0x22f6d50` has `unwind.result = "padding"` (trailing `DW_CFA_nop` alignment byte in `.eh_frame`, matching `tools/unwind_compare_115.py` and `tools/unwind_registry.py`); `0x5a124d0` and `0x5a12b50` have exact `unwind.result = "equal"` including LSDA.
