# RE-010 #3919: `Exchange<A>::convert_margin_modes` 3-twin family (`0x2c4e550`, `0x55ba650`, `0x55bafd0`)

- Component ID: `exchange` (issue #3919).
- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `108ff285664468b2332676b44b343f4564eb9fce` (`origin/main`). No reference source was used.
- Claim status:
  - **Observation:** The three complete `.eh_frame` FDE extents (`2,420 B` each, `7,260 B` total), their inbound `call rel32` call sites (`0x2c48b98` in `0x2c47660`, `0x55b3c58` in `0x55b2720`, `0x55adf58` in `0x55aca20`), all 34 relocation target VAs / `.rela.dyn` `R_X86_64_RELATIVE` GOT slots / `.rodata` UTF-8 error literal slices and `core::panic::Location` (`l1/src/perp_meta.rs:163:38`), exact unwind records (`FDE 84 B`, `LSDA 93 B`, `14` call sites, node digest `a630781eec0de62f`), and exact `2,284 / 2,284` (`0` non-relocation byte diffs) comparison across all three twins in [`records.json`](records.json) and [`offline.log`](offline.log).
  - **Inference:** Crate, module, struct, and method names (`base_l1map::L1Map`, `ext::L1Error`, `ext::MarginMode`, `ext::Unval`, `ext::PerpAssetInfo`, `ext::PerpMeta`, `ext::PerpDex`, `ext::PerpDexs`, `exch::Exchange<SimAux | LiveAux>::convert_margin_modes`, `SimAux` / `LiveAux`) are clean-room names chosen to match the observed ABI and layout. Component ownership (`exchange`) follows `RE-001-node115-open-lead-rulings/rulings.tsv` (`0x2c4e550`, `0x55ba650`, `0x55bafd0` and their callers `0x2c47660`, `0x55b2720`, `0x55aca20` all ruled `strong` `exchange`, adjacent to `Exchange<A>::convert_oi_caps` at `0x2c4efa0`/`0x55bbaf0`/`0x55bc580`).
  - **Unresolved / excluded:** The three stand-in domain callees (`L1Map::insert`, `PerpDexs::by_name`, `coin_to_perp`) and external allocator/runtime symbols (`_rjem_malloc`, `_rjem_sdallocx`, `core::option::unwrap_failed`, `alloc::raw_vec::handle_error`, `core::panicking::panic_in_cleanup`, `_Unwind_Resume@plt`) are not reconstructed here. No progress gate is requested (`exchange.gates.identity` remains `false`).
- Scope included and excluded:
  - Included: complete `.text` FDEs `[0x2c4e550, 0x2c4eec4)`, `[0x55ba650, 0x55bafc4)`, and `[0x55bafd0, 0x55bb944)` (`3 × 2,420 B = 7,260 B`).
  - Excluded: the callers `0x2c47660` / `0x55b2720` / `0x55aca20`, the adjacent `convert_oi_caps` family (`0x2c4efa0` / `0x55bbaf0` / `0x55bc580`), and all callee windows (even where our build happens to emit matching `dying_next` / `drop_in_place` / `CharSearcher::next_match` bodies, those are not registered in this packet's shard).

## Reproduce

Requirements: offline Rust `1.95.0` with target `x86_64-unknown-linux-gnu` and Python 3 (stdlib only; zero external crates, zero network access, `Cargo.lock` contains 0 `registry+` entries). Neither `artifacts/node/115/hl-node` nor any compiled object is ever executed.

```sh
d=research/work-items/RE-010-i3919-exchange-margin-modes-convert-115
rustfmt +1.95.0 --edition 2021 --check "$d"/harness/*/src/*.rs
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --rebuild --controls
python3 -B tools/run_tests.py tests --only test_exchange_margin_modes_convert_115.py
```

Underlying Cargo invocation (run automatically inside isolated temporary `CARGO_TARGET_DIR` + empty `CARGO_HOME` + `CARGO_INCREMENTAL=0` by `verify.py --rebuild`):

```sh
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3919-exchange-margin-modes-convert-115/harness/Cargo.toml \
  -p exch -- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units=5
```

Key pinned digests:
- `artifacts/node/115/hl-node`: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- `bodies.bin` (`4,840 B` = `2,420 B` `SimAux` at offset `0` + `2,420 B` `LiveAux` at offset `2420`): `cc812e306d97a4ec44952b5bc7e2db090b61087bca78d5734bb9c5a48be14070`
- `SimAux` compiled body (`[0..2420)`): `ece75eee7368876b3d4f9571c52523fbd48438f20ba89f83fb6f5685a305cf5b`
- `LiveAux` compiled body (`[2420..4840)`): `e795c86638220d45d3ffd823220334a0aa1d1d01a629a6957bfcb4fca5fc1dc8`
- `records.json`: `52195549a16ded715c586dc894c05e3cc0c097bc0cf51808ce4bb149ea86dda6`

## Evidence

| Target FDE (VA) | Variant | `perp_dexs` / `hip3_no_cross` offsets | Inbound caller | Bytes | Raw equal | Outside 34 fields (136 B) | Unwind verdict |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| `[0x2c4e550, 0x2c4eec4)` | `SimAux` | `+0x7c0` / `+0x42ae` | `0x2c48b98` (`0x2c47660`) | 2,420 | 2,287 / 2,420 | **2,284 / 2,284** (`0` diffs) | `equal` (`a630781eec0de62f`) |
| `[0x55ba650, 0x55bafc4)` | `SimAux` | `+0x7c0` / `+0x42ae` | `0x55b3c58` (`0x55b2720`) | 2,420 | 2,303 / 2,420 | **2,284 / 2,284** (`0` diffs) | `equal` (`a630781eec0de62f`) |
| `[0x55bafd0, 0x55bb944)` | `LiveAux` | `+0x1330` / `+0x4e1e` | `0x55adf58` (`0x55aca20`) | 2,420 | 2,303 / 2,420 | **2,284 / 2,284** (`0` diffs) | `padding` (`7cd6b453a71d6e33`) |

Function semantics recovered from node #115 disassembly (independent clean-room Rust in `harness/exch/src/main.rs`, `harness/ext/src/lib.rs`, `harness/base_l1map/src/lib.rs`, all `#![forbid(unsafe_code)]`; FFI-only jemalloc symbol shim in `harness/jem_abi/src/lib.rs`):
- Iterates `for (coin, margin_mode) in modes` over `L1Map<Unval<String>, MarginMode>` (`Store::Small(VecDeque)` / `Store::Large(BTreeMap)`).
- Calls `self.perp(&coin)?`: validates `coin.0.len() <= 100` (else `L1Error::TooLong`, tag `0x158`), splits on `':'` (`CharSearcher::next_match`), looks up `PerpDexs::by_name`, and resolves `coin_to_perp`.
- Checks `if perp_dex.hip3_schema.is_some() && self.hip3_no_cross && margin_mode == MarginMode::Normal`, returning `Err(L1Error::Custom("cross margin not supported".to_owned()))` (`tag 0xf0`, `26 B`).
- Looks up `let asset_info = perp_dex.meta.asset_info(asset)` (`asset / 10_000 == self.pdi` and `asset % 10_000 < self.universe.len()`, else `core::option::unwrap_failed` at `l1/src/perp_meta.rs:163:38`).
- Checks `if asset_info.margin_mode == MarginMode::Normal && margin_mode != MarginMode::Normal`, returning `Err(L1Error::Custom("Cannot change normal margin mode to strict isolated or no cross margin mode".to_owned()))` (`tag 0xf0`, `75 B`).
- Inserts `(asset, margin_mode)` into the output `L1Map<usize, MarginMode>` and returns `Ok(res)`.

Stand-ins and safe build devices (explicitly disclosed):
1. **Interior mutability (`_interior_mut: Cell<u8>` on `Exchange<A>`):** Real `Exchange<A>` is `!Freeze` (contains interior-mutable fields), so `&Exchange<A>` does not receive LLVM `readonly`, keeping the `[self + 0x42ae]` / `[self + 0x4e1e]` `hip3_no_cross` load inside the loop rather than LICM-hoisted to the preheader.
2. **Short-circuit evaluation order (`is_hip3 && self.hip3_no_cross && margin_mode == MarginMode::Normal` and `asset_info.margin_mode == MarginMode::Normal && margin_mode != MarginMode::Normal`):** Matches node #115 branch ordering, `_rjem_sdallocx@GOT` hoisting into `r15`, block placement of the 75-byte vs 26-byte `L1Error::Custom` paths, and `TailDuplication` of the `coin` drop check.
3. **CGU count (`-C codegen-units=5` on `exch`):** Places `alloc::collections::btree::map::IntoIter::dying_next` and its `btree::navigate` helpers in the same pre-link CGU so `FunctionAttrs` infers `captures(none)` on `dying_next`'s `self` parameter before ThinLTO import (matching `#115`, where `dying_next` does not escape `%iter` and GVN PRE hoists `VecDeque::cap` once before the `len == 0` guard in both `VecDeque` drop paths).
4. **Harness support items:** `let _keep = String::new();` in `Unval::validate` (retaining empty-`String` MIR shape), `find_char` in `ext` (preventing single-caller inlining of `CharSearcher::next_match`), and `consume_res` in `exch` (instantiating `dying_next::<usize, MarginMode>` so `drop_in_place::<L1Map<usize, MarginMode>>` outlines identically).
5. **Stand-in callees and types:** `L1Map::insert`, `PerpDexs::by_name`, and `coin_to_perp` are `#[inline(never)]` ABI stand-ins; `Exchange<A>`, `PerpDex`, `PerpMeta`, `PerpAssetInfo`, and `L1Error` carry only the observed field offsets/tags and opaque padding.

Relocation closure (all `34 / 34` fields per twin verified in [`records.json`](records.json)):
- **11 `PLT32` (`kind=4`):**
  - `dying_next<Unval<String>, MarginMode>` (5×): `0x2441910` (`0x2c4e550`) / `0x51e4170` (`0x55ba650`, `0x55bafd0`) — compiled callee matches node outside its 8 relocations (`938 B`).
  - `CharSearcher::next_match` (1×): `0x43cd290` — compiled callee matches node outside its 4 relocations (`754 B`).
  - `L1Map<usize, MarginMode>::insert` (1×): `0x2dc5cd0` / `0x4dd65e0` — **stand-in interface only**.
  - `dying_next<usize, MarginMode>` (1×): `0x24441a0` / `0x51db260` — compiled callee matches node outside its 8 relocations (`834 B`).
  - `drop_in_place<L1MapIntoIter<Unval<String>, MarginMode>>` (1×): `0x2c8f7c0` / `0x562aa20` — compiled callee matches node outside its 6 relocations (`417 B`).
  - `drop_in_place<L1Map<usize, MarginMode>>` (1×): `0x2c83630` / `0x5621a30` — compiled callee matches node outside its 2 relocations (`155 B`).
  - `_Unwind_Resume@plt` (1×): `0x63f0a50` — external libunwind PLT thunk.
- **15 `GOTPCREL` (`kind=9`, every slot verified in `.rela.dyn` `R_X86_64_RELATIVE`):**
  - `PerpDexs::by_name` (`0x64e6a68 -> 0x446af70`) and `coin_to_perp` (`0x64e69b8 -> 0x421a8b0`) — **stand-in interfaces only**.
  - `_rjem_sdallocx` (8×, `0x64df4a0 -> 0x635de30`) and `_rjem_malloc` (2×, `0x64df480 -> 0x6355830`) — extern C jemalloc ABI symbols.
  - `core::option::unwrap_failed` (`0x64df830 -> 0x1680c10`), `alloc::raw_vec::handle_error` (`0x64df498 -> 0x141e264`), and `core::panicking::panic_in_cleanup` (`0x64df4c0 -> 0x1680cab`) — Rust sysroot panic symbols.
- **8 `PC32` (`kind=2`, every byte verified in `.rodata` / `.data.rel.ro`):**
  - 5 × 16 B overlapping slices of `"Cannot change normal margin mode to strict isolated or no cross margin mode"` (`0x60e35f` for `0x2c4e550`; `0x929f79` for `0x55ba650`/`0x55bafd0`).
  - 2 × 16 B overlapping slices of `"cross margin not supported"` (`0x60e345` for `0x2c4e550`; `0x929f5f` for `0x55ba650`/`0x55bafd0`).
  - 1 × `core::panic::Location` at `0x64768a8` (`.rela.dyn` `R_X86_64_RELATIVE -> 0x437df7` = `"l1/src/perp_meta.rs"`, len `19`, line `163`, col `38`; harness emits local `ext/src/lib.rs` `Location`).

Two-build determinism & negative controls (recorded in [`offline.log`](offline.log)):
- Two clean isolated offline builds produced byte-identical `bodies.bin` (`4,840 B`) and `records.json`.
- Exhaustive single-byte corruption across all `2,284 × 3 = 6,852` non-relocation bytes rejected.
- Truncated/extended extent, deleted/empty relocations, cross-twin `SimAux`/`LiveAux` swap (`+0x7c0`/`+0x42ae` vs `+0x1330`/`+0x4e1e`), `.rodata` string flip, panic `Location` flip, GOT target mutation, `.eh_frame` CFA/LSDA object flips, `unwind_registry` verdict/size mismatches, LFS pointer stub, wrong node SHA-256, and two compiled source-level mutations (`LiveAux([u8; 0xb78])` and `self.0.len() <= 99`) all rejected.

## Results and limitations

- **Matched `.text` coverage:** `7,260 / 7,260 B` across 3 complete FDEs (`3 × 2,420 B`), `6,852 / 6,852` non-relocation bytes equal (`0` diffs), `6,893 / 7,260` raw-equal bytes, `102 / 102` relocation fields (`34 × 3`) bound and verified.
- **Unwind verification (`tools/unwind_compare_115.py` & `tools/unwind_registry.py`):**
  - `0x2c4e550` & `0x55ba650` (`SimAux`): `equal` (`a630781eec0de62f`, FDE `84 B`, LSDA `93 B`, `14` call sites).
  - `0x55bafd0` (`LiveAux`): `padding` (`7cd6b453a71d6e33`, identical CIE, personality, LSDA, types, and CFA program; 4 trailing `DW_CFA_nop` bytes emitted solely because `LiveAux` is the final FDE in `cgu.0.rcgu.o`, rounded to 8-byte `.eh_frame` end alignment).
- **Limitations:** Three domain callees (`L1Map::insert`, `PerpDexs::by_name`, `coin_to_perp`) remain stand-ins, `core::panic::Location` refers to the local harness path rather than `l1/src/perp_meta.rs:163:38`, and `bodies.bin` holds unplaced relocatable object code rather than a linked image. No progress gate is requested (`exchange.gates.identity` stays `false`).
- **Next concrete question:** Reconstruct the remaining stand-in callees (`PerpDexs::by_name` `0x446af70`, `coin_to_perp` `0x421a8b0`, `L1Map<usize, MarginMode>::insert` `0x2dc5cd0`/`0x4dd65e0`) and caller action dispatch (`0x2c47660`/`0x55b2720`/`0x55aca20`).
