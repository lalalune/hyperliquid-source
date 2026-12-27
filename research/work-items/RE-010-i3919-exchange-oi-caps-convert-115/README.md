# RE-010 #3919: `Exchange<A>::convert_oi_caps` 3-twin family (`0x2c4efa0`, `0x55bbaf0`, `0x55bc580`)

- Component ID: `exchange` (issue #3919).
- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `3a2ab957b183a2955a8848616ff36a956d078d9c` (`origin/main`). No reference source was used.
- Claim status:
  - **Observation:** The three complete `.eh_frame` FDE extents (`2,691 B` each, `8,073 B` total), their inbound `call rel32` call sites (`0x2c490a3` in `0x2c47660`, `0x55ae463` in `0x55aca20`, `0x55b4163` in `0x55b2720`), all 43 relocation target VAs / `.rela.dyn` `R_X86_64_RELATIVE` GOT slots / `.rodata` IEEE-754 `f64` constants and UTF-8 error strings, exact unwind records (`FDE 84 B`, `LSDA 69 B`, `10` call sites, node digest `3ed8dcdf28eefe5b`), and exact `2,519 / 2,519` (`0` non-relocation byte diffs) comparison across all three twins in [`records.json`](records.json) and [`offline.log`](offline.log).
  - **Inference:** Crate, module, struct, and method names (`base_l1map::L1Map`, `ext::L1Error`, `ext::Unval`, `ext::PerpDexs`, `exch::Exchange<SimAux | LiveAux>::convert_oi_caps`, `SimAux` / `LiveAux`) are clean-room names chosen to match the observed ABI and layout. Component ownership (`exchange`) follows `RE-001-node115-open-lead-rulings/rulings.tsv` (`0x2c47660`, `0x55aca20`, `0x55b2720`, `0x55bbaf0`, `0x55bc580` all ruled `exchange`, bracketed between `exchange/impl_vault.rs` and `exchange/impl_spot_deploy.rs`); prior semantic oracle evidence on `0x2c4efa0` is in [`RE-010-node115-set-oi-caps-resolve`](../RE-010-node115-set-oi-caps-resolve/).
  - **Unresolved / excluded:** The four stand-in callees (`L1Map::insert`, `PerpDexs::by_name`, `coin_to_perp`, `current_oi`) and external allocator/runtime symbols (`_rjem_malloc`, `_rjem_sdallocx`, `alloc::raw_vec::handle_error`, `core::panicking::panic_in_cleanup`, `_Unwind_Resume@plt`) are not reconstructed here. No progress gate is requested (`exchange.gates.identity` remains `false`).
- Scope included and excluded:
  - Included: complete `.text` FDEs `[0x2c4efa0, 0x2c4fa23)`, `[0x55bbaf0, 0x55bc573)`, and `[0x55bc580, 0x55bd003)` (`3 × 2,691 B = 8,073 B`).
  - Excluded: the callers `0x2c47660` / `0x55aca20` / `0x55b2720`, the `apply` step `0x2c44900`, the unrelated `2,691 B` `convertToMultiSigUser` family (`0x2c77bb0` / `0x5610500` / `0x5610f90`), and all callee windows (even where our build happens to emit matching `dying_next` / `drop_in_place` / `CharSearcher::next_match` bodies, those are not registered in this packet's shard).

## Reproduce

Requirements: offline Rust `1.95.0` with target `x86_64-unknown-linux-gnu` and Python 3 (stdlib only; zero external crates, zero network access, `Cargo.lock` contains 0 `registry+` entries). Neither `artifacts/node/115/hl-node` nor any compiled object is ever executed.

```sh
d=research/work-items/RE-010-i3919-exchange-oi-caps-convert-115
rustfmt +1.95.0 --edition 2021 --check "$d"/harness/*/src/*.rs
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_exchange_oi_caps_convert_115.py
```

Underlying Cargo invocation (run automatically inside isolated temporary `CARGO_TARGET_DIR` + empty `CARGO_HOME` + `CARGO_INCREMENTAL=0` by `verify.py --rebuild`):

```sh
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3919-exchange-oi-caps-convert-115/harness/Cargo.toml \
  -p exch -- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units=4
```

Key pinned digests:
- `artifacts/node/115/hl-node`: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- `bodies.bin` (`5,382 B` = `2,691 B` `SimAux` at offset `0` + `2,691 B` `LiveAux` at offset `2691`): `c8ea759502caa12b21ff0323b74ce3387047770f3412fcf1913767a065a524e1`
- `SimAux` compiled body (`[0..2691)`): `0ac28329362a338feb37b3ca22677a60976e2f60fbd08fd5b52ffeab6a065fec`
- `LiveAux` compiled body (`[2691..5382)`): `c74084f2684d88e80e426c6771dea65e6146db94eea91c481099696e56a83d86`

## Evidence

| Target FDE (VA) | Variant | `perp_dexs` offset | Inbound caller | Bytes | Raw equal | Outside 43 fields (172 B) | Unwind verdict |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| `[0x2c4efa0, 0x2c4fa23)` | `SimAux` | `+0x7c0` | `0x2c490a3` (`0x2c47660`) | 2,691 | 2,522 / 2,691 | **2,519 / 2,519** (`0` diffs) | `equal` (`3ed8dcdf28eefe5b`) |
| `[0x55bbaf0, 0x55bc573)` | `LiveAux` | `+0x1330` | `0x55ae463` (`0x55aca20`) | 2,691 | 2,541 / 2,691 | **2,519 / 2,519** (`0` diffs) | `padding` (`c005f7c389f25ac4`) |
| `[0x55bc580, 0x55bd003)` | `SimAux` | `+0x7c0` | `0x55b4163` (`0x55b2720`) | 2,691 | 2,541 / 2,691 | **2,519 / 2,519** (`0` diffs) | `equal` (`3ed8dcdf28eefe5b`) |

Behavior and ABI observations (consistent with [`RE-010-node115-set-oi-caps-resolve`](../RE-010-node115-set-oi-caps-resolve/)):
- Signature: `fn(&Exchange<A>, L1Map<Unval<String>, Option<Unval<u64>>>) -> Result<L1Map<u64, Option<u64>>, L1Error>`.
- `L1Error` is a 112-byte `#[repr(u16)]` enum with max discriminant `0x1a1` (`Ok` niche `0x1a2`), `Custom(String) = 0xf0`, `CapTooLarge = 0x154`, `UnknownDex = 0x156`, `TooLong = 0x158`.
- `Exchange<A>` holds `perp_dexs: PerpDexs` at `+0x7c0` for `SimAux` (`0x2c4efa0`, `0x55bc580`) and `+0x1330` (`+0x7c0 + 0xb70`) for `LiveAux` (`0x55bbaf0`).
- Loop over `caps` (`L1MapIntoIter`, `Large`/`BTreeMap` arm tested before `Small`/`VecDeque`):
  1. `coin.validate()`: accepts `len <= 100`, otherwise returns `L1Error::TooLong` (`0x158`).
  2. `perp_dexs.by_symbol(name)`: splits on `':'` via `CharSearcher::next_match` (`0x43cd290`) and calls `by_name` (`0x446af70`).
  3. `coin_to_perp(name, dex)` (`0x421a8b0`) resolves `asset: u64`.
  4. For `Some(cap)`: `cap.validate()` rejects `>= 0x0ccc_cccc_cccc_cccc` (`L1Error::CapTooLarge`, `0x154`), rejects `< 1_000_000` (`"Open interest cap too low"`), queries `current_oi(perp_dex, asset)` (`0x4485840`), and rejects when `None` or `(cap as i64) < (finite_clamp(cur_oi as f64 * 0.5, i64::MIN as f64, i64::MAX as f64) as i64)` (`"Open interest cap must be at least half of the current open interest"`).
  5. Inserts `(asset, cap)` into `res: L1Map<u64, Option<u64>>` via `L1Map::insert` (`0x2dbefa0` / `0x4dd3d10`).

Analysis was complete across all 3 FDEs and all 43 relocation fields per twin (no timeouts or partial ranges).

## Implementation and comparison

Independent 4-crate offline workspace under [`harness/`](harness/):
- `jem_abi`: FFI-only `GlobalAlloc` shim declaring `_rjem_malloc`/`_rjem_sdallocx` (cross-compiles without linking or running; unsafe FFI confined strictly to `jem_abi`).
- `base_l1map` (`#![forbid(unsafe_code)]`): `L1Map`, `L1MapIntoIter`, `finite_clamp`, and `#[inline(never)]` stand-in `L1Map::insert`.
- `ext` (`#![forbid(unsafe_code)]`): `L1Error`, `Unval<String>`, `Unval<u64>`, `PerpDexs::by_symbol`, `find_char`, and `#[inline(never)]` stand-ins `PerpDexs::by_name`, `coin_to_perp`, `current_oi`.
- `exch` (`#![forbid(unsafe_code)]`): `Exchange<A>`, `parse::perp`, `action::convert_oi_caps`, `consume_res`, and monomorphization drivers `run_sim` / `run_live`.

Four source and build-shape choices determine exact codegen parity:
1. **`-C codegen-units=4` + `#[inline(never)]` `L1Map::insert` stand-in:** Places `LazyLeafRange::take_front` in the same CGU as `dying_next`, allowing LLVM to infer `captures(none)` on `L1MapIntoIter`, hoisting capacity loads before the `r12` branch and packing the stack frame to `sub rsp, 0x1d8`.
2. **Branch polarity `self.0.len() <= 100` in `Unval<String>::validate`:** Matches LLVM RPO block ordering, SSE execution-domain selection (`movupd`/`movapd`/`movups`/`movaps`), and `BranchFolder` landing-pad tail-merging (`-6 B` -> exact `2,691 B`).
3. **Single shared 68-byte error path (`current_oi(...).is_none_or(...)`):** Matches `StackSlotColoring` spill-slot weights assigning `[rsp+0x08]` to `&self.perp_dexs` and `[rsp+0x10]` to `sret`.
4. **Harness support items:** `let _keep = String::new();` in `Unval::validate` (retaining empty-`String` MIR shape), `find_char` in `ext` (preventing `CharSearcher::next_match` single-caller inlining), and `consume_res` in `exch` (instantiating `dying_next::<u64, Option<u64>>` so `drop_in_place::<L1Map<u64, Option<u64>>>` outlines identically).

Relocation closure (all `43 / 43` fields per twin verified in [`records.json`](records.json)):
- **11 `PLT32` (`kind=4`):**
  - `dying_next<Unval<String>, Option<Unval<u64>>>` (5×): `0x2448e50` (`0x2c4efa0`) / `0x51dd330` (`0x55bbaf0`, `0x55bc580`) — compiled callee matches node outside its 8 relocations (`938 B`).
  - `CharSearcher::next_match` (1×): `0x43cd290` — compiled callee matches node outside its 4 relocations (`754 B`).
  - `L1Map<u64, Option<u64>>::insert` (1×): `0x2dbefa0` / `0x4dd3d10` — **stand-in interface only** (`1,129 B` in node).
  - `dying_next<u64, Option<u64>>` (1×): `0x2447830` / `0x51da3a0` — compiled callee matches node outside its 8 relocations (`938 B`).
  - `drop_in_place<L1MapIntoIter<Unval<String>, Option<Unval<u64>>>>` (1×): `0x2c92ae0` / `0x562d400` — compiled callee matches node outside its 6 relocations (`449 B`).
  - `drop_in_place<L1Map<u64, Option<u64>>>` (1×): `0x2c8f590` / `0x562a860` — compiled callee matches node outside its 2 relocations (`171 B`).
  - `_Unwind_Resume@plt` (1×): `0x63f0a50` — external libunwind PLT thunk.
- **19 `GOTPCREL` (`kind=9`, every slot verified in `.rela.dyn` `R_X86_64_RELATIVE`):**
  - `PerpDexs::by_name` (`0x64e6a68 -> 0x446af70`), `coin_to_perp` (`0x64e69b8 -> 0x421a8b0`), `current_oi` (`0x64e7ca0 -> 0x4485840`) — **stand-in interfaces only**.
  - `_rjem_sdallocx` (12×, `0x64df4a0 -> 0x635de30`) and `_rjem_malloc` (2×, `0x64df480 -> 0x6355830`) — extern C jemalloc ABI symbols.
  - `alloc::raw_vec::handle_error` (`0x64df498 -> 0x141e264`) and `core::panicking::panic_in_cleanup` (`0x64df4c0 -> 0x1680cab`) — Rust sysroot panic symbols.
- **13 `PC32` (`kind=2`, every byte verified in `.rodata`):**
  - 7 IEEE-754 `f64` constants (`0.5` at `0x459490`, `-2^63` at `0x459808`, `+2^63` at `0x459360`, `0x43dfffffffffffff` at `0x458e50`).
  - 4 × 16 B chunks of `"Open interest cap must be at least half of the current open interest"` (`0x60e3f1` for `0x2c4efa0`; `0x92a00b` for `0x55bbaf0`/`0x55bc580`).
  - 2 × 16 B chunks of `"Open interest cap too low"` (`0x60e435` for `0x2c4efa0`; `0x92a04f` for `0x55bbaf0`/`0x55bc580`).

Two-build determinism & negative controls (recorded in [`offline.log`](offline.log)):
- Two clean isolated offline builds produced byte-identical `bodies.bin` (`5,382 B`) and `records.json`.
- Exhaustive single-byte corruption across all `2,519 × 3 = 7,557` non-relocation bytes rejected.
- Truncated/extended extent, deleted/empty relocations, cross-twin `SimAux`/`LiveAux` swap (`+0x7c0` vs `+0x1330`), `.rodata` constant flip, GOT target mutation, `.eh_frame` CFA/LSDA object flips, `unwind_registry` verdict/size mismatches, LFS pointer stub, wrong node SHA-256, and two compiled source-level mutations (`LiveAux([u8; 0xb78])` and `cap < 1_000_001`) all rejected.

## Results and limitations

- **Matched `.text` coverage:** `8,073 / 8,073 B` across 3 complete FDEs (`3 × 2,691 B`), `7,557 / 7,557` non-relocation bytes equal (`0` diffs), `129 / 129` relocation fields (`43 × 3`) bound and verified.
- **Unwind verification (`tools/unwind_compare_115.py` & `tools/unwind_registry.py`):**
  - `0x2c4efa0` & `0x55bc580` (`SimAux`): `equal` (`3ed8dcdf28eefe5b`, FDE `84 B`, LSDA `69 B`, `10` call sites).
  - `0x55bbaf0` (`LiveAux`): `padding` (`c005f7c389f25ac4`, identical CIE, personality, LSDA, types, and CFA program; 4 trailing `DW_CFA_nop` bytes emitted solely because `LiveAux` is the final FDE in `cgu.0.rcgu.o`, rounded to 8-byte `.eh_frame` end alignment).
- **Limitations:** Four domain callees (`L1Map::insert`, `PerpDexs::by_name`, `coin_to_perp`, `current_oi`) remain stand-ins, and `bodies.bin` holds unplaced relocatable object code rather than a linked image. No progress gate is requested (`exchange.gates.identity` stays `false`).
- **Next concrete question:** Reconstruct the separate 3-twin `2,691 B` `convertToMultiSigUser` family (`0x2c77bb0`, `0x5610500`, `0x5610f90`) and the four `convert_oi_caps` stand-in callees (`0x2dbefa0`/`0x4dd3d10`, `0x446af70`, `0x421a8b0`, `0x4485840`) to close the call chain end-to-end.
