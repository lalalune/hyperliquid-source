# RE-010 #3919: `Exchange<A>::update_hip3_oracle_pxs` 3-twin family (`0x2c4fe30`, `0x55bd810`, `0x55be0d0`)

- Component ID: `exchange` (issue #3919).
- Target release and full SHA-256: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `a4ad5d854ba7c886cf2b2ec0a3f048c1c82c311d` (`origin/main`). No reference source was used; only repo-vendored `rust_decimal-1.36.0` (with its vendored deps `arrayvec-0.7.9`, `num-traits-0.2.19`, `autocfg-1.5.1`) is linked via local `[patch.crates-io]`.
- Claim status:
  - **Observation:** The three complete `.eh_frame` FDE extents (`2,225 B` each, `6,675 B` total), their inbound `call rel32` call sites (`0x2c4d618` in `0x2c4d2f0`, `0x55b9718` in `0x55b93f0`, `0x55b8748` in `0x55b8420`), all 55 relocation target VAs / `.rela.dyn` `R_X86_64_RELATIVE` GOT slots / `.rodata` float constants, `"HYPE"`/`"PURR"` literals, `DECIMAL_DIVISORS[0..7]`, `Decimal::ZERO`, `<L1Error as Debug>::vtable`, and four `core::panic::Location` structs (`l1/src/perp_meta.rs:163:38`, `l1/src/asset/pdi.rs:32:14`, `l1/src/dex_registry/clearinghouses.rs:11:29`, `l1/src/perp_meta.rs:287:28`), exact unwind records (`FDE 84 B`, `LSDA 93 B`, `14` call sites, node digest `e3c6d09d201d10ac`), and exact `2,005 / 2,005` (`0` non-relocation byte diffs) comparison across all three twins in [`records.json`](records.json) and [`offline.log`](offline.log).
  - **Inference:** Crate, module, struct, and method names (`base_l1map::L1Map`, `ext::L1Error`, `ext::Time`, `ext::Oracle`, `ext::Pdi`, `ext::PerpAssetInfo`, `ext::PerpMeta`, `ext::Hip3Sub`, `ext::PerpDex`, `ext::Clearinghouses`, `exch::Exchange<SimAux | LiveAux>::update_hip3_oracle_pxs`, `exch::apply::Exchange<A>::apply_oracle_update`, `SimAux` / `LiveAux`) are clean-room names chosen to match the observed ABI and layout. Component ownership (`exchange`) follows `RE-001-node115-open-lead-rulings/rulings.tsv` (`0x2c4fe30`, `0x55bd810`, `0x55be0d0` and their callers all ruled `strong` `exchange`).
  - **Unresolved / excluded:** The three stand-in domain callees (`Oracle::px_fresh`, `L1Map<usize, Decimal>::insert`, `Exchange<A>::apply_oracle_update`), the stand-in `L1Error` enum variant set (`drop_in_place<L1Error>` / `<L1Error as Debug>::vtable`), and external allocator/libm/runtime symbols (`_rjem_sdallocx`, `round`, `core::option::unwrap_failed`, `core::result::unwrap_failed`, `panic_const_{add,mul,sub}_overflow`, `core::panicking::panic_in_cleanup`, `_Unwind_Resume@plt`) are not reconstructed here. No progress gate is requested (`exchange.gates.identity` remains `false`).
- Scope included and excluded:
  - Included: complete `.text` FDEs `[0x2c4fe30, 0x2c506e1)`, `[0x55bd810, 0x55be0c1)`, and `[0x55be0d0, 0x55be981)` (`3 × 2,225 B = 6,675 B`).
  - Excluded: the callers `0x2c4d2f0` / `0x55b93f0` / `0x55b8420`, the `apply_oracle_update` callees `0x2c509b0` / `0x55bef10` / `0x55c0010`, and all library/runtime callee windows (not registered in this packet's shard).

## Reproduce

Requirements: offline Rust `1.95.0` with target `x86_64-unknown-linux-gnu` and Python 3 (stdlib only; zero registry dependencies, zero network access, `Cargo.lock` contains 0 `registry+` entries, patching only repo-vendored `rust_decimal-1.36.0`, `arrayvec-0.7.9`, `num-traits-0.2.19`, `autocfg-1.5.1`). Neither `artifacts/node/115/hl-node` nor any compiled object is ever executed.

```sh
d=research/work-items/RE-010-i3919-exchange-hip3-oracle-pxs-115
rustfmt +1.95.0 --edition 2021 --check "$d"/harness/*/src/*.rs
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --rebuild --controls
python3 -B tools/run_tests.py tests --only test_exchange_hip3_oracle_pxs_115.py
```

Underlying Cargo invocation (run automatically inside isolated temporary `CARGO_TARGET_DIR` + empty `CARGO_HOME` + `CARGO_INCREMENTAL=0` by `verify.py --rebuild`):

```sh
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3919-exchange-hip3-oracle-pxs-115/harness/Cargo.toml \
  -p exch -- -C save-temps -C symbol-mangling-version=v0 -C linker=true
```

Key pinned digests:
- `artifacts/node/115/hl-node`: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- `bodies.bin` (`4,450 B` = `2,225 B` `SimAux` at offset `0` + `2,225 B` `LiveAux` at offset `2225`): `f2efdcb262b2d038d12d92b1952a38ebef4a4eb7611d143a60fddacab50b382d`
- `SimAux` compiled body (`[0..2225)`): `aa465179d3af32e2f94ed33343c272ce78a236409db0092fc66702a12efd2cc7`
- `LiveAux` compiled body (`[2225..4450)`): `e2857b844641097282197df6f532c8d2551273cc03dea62f471e352a835850bd`
- `records.json`: `9c4dc1db1744199037cadc58993f4ec0f60b9faed8538e139139a3165e4ea0ab`

## Evidence

| Target FDE (VA) | Variant | `perp_dexs` offset | Inbound caller | Bytes | Raw equal | Outside 55 fields (220 B) | Unwind verdict |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| `[0x2c4fe30, 0x2c506e1)` | `SimAux` | `+0x7c0` | `0x2c4d618` (`0x2c4d2f0`) | 2,225 | 2,012 / 2,225 | **2,005 / 2,005** (`0` diffs) | `equal` (`e3c6d09d201d10ac`) |
| `[0x55bd810, 0x55be0c1)` | `LiveAux` | `+0x1330` | `0x55b9718` (`0x55b93f0`) | 2,225 | 2,032 / 2,225 | **2,005 / 2,005** (`0` diffs) | `equal` (`e3c6d09d201d10ac`) |
| `[0x55be0d0, 0x55be981)` | `SimAux` | `+0x7c0` | `0x55b8748` (`0x55b8420`) | 2,225 | 2,033 / 2,225 | **2,005 / 2,005** (`0` diffs) | `equal` (`e3c6d09d201d10ac`) |

Function semantics recovered from node #115 disassembly (independent clean-room Rust in `harness/exch/src/main.rs`, `harness/ext/src/lib.rs`, `harness/base_l1map/src/lib.rs`, all `#![forbid(unsafe_code)]`; FFI-only jemalloc symbol shim in `harness/jem_abi/src/lib.rs`; repo-vendored `rust_decimal-1.36.0`):
- Fetches `dex = self.perp_dexs.get(pdi)` and `main_dex = self.perp_dexs.get(Pdi(0))` (panicking via `Result::unwrap` with `L1Error::UnknownDex`, tag `0x156`, on out-of-bounds), creates an empty `fallback_pxs: L1Map<usize, Decimal>`, copies `time = self.time`, and checks `dex.check_hip3()?`: requires both `deployer.is_some()` and `sub.is_some()` (else `L1Error::NoHip3Schema`, tag `0x19e`) and `dex.collateral_token == 0` (else `L1Error::NonZeroCollateral`, tag `0x101`).
- Reads `usdt_usdc_px = self.usdt_usdc_px` (`+0x7a0`) and iterates `for i in 0..dex.meta.universe.len()`:
  - Computes `asset = dex.meta.pdi.perp(i)` (`pdi * 10_000 + i`, overflow-checked) and looks up `main_asset = dex.main_asset(asset)` in `dex.sub.asset_to_main` (`L1Map<usize, usize>`, searching either `BTreeMap` or `VecDeque::binary_search_by`), continuing if `None`.
  - Calls `main_dex.oracle.px_fresh(main_asset, &time, false)`, continuing if `None`.
  - Computes `mult = main_dex.meta.px_mult_from_px(main_asset, usdt_usdc_px)` (`1.0` for main-DEX `"HYPE"` / `"PURR"`, else `(usdt_usdc_px - 1.0) + 1.0`).
  - Scales `raw = ((raw_px.get() as f64) * mult).round()`, clamps `raw.max(0.0)` into `[0.0, u64::MAX as f64]` (mapping non-finite to `0.0`), computes `scaled_px = (bounded as u64).max(1)`, divides by `DECIMAL_DIVISORS[6 - sz_decimals]` via `main_dex.meta.px_to_f64(main_asset, scaled_px)`, converts via `rust_decimal::Decimal::from_f64` (mapping `None` to `L1Error::InvalidDecimal`, tag `0xb0`), and inserts `(asset, dec)` into `fallback_pxs` (dropping `Err(e)` silently on overflow/invalid decimal).
- Tail-invokes `self.apply_oracle_update(false, oracle_pxs, Some(*updater), fallback_pxs, dex)` (internal fastcc calling convention, passing `dex` on the stack at `[rsp]`).

Stand-ins and safe build devices (explicitly disclosed):
1. **Interior mutability (`_interior_mut: Cell<u8>` on `Exchange<A>`):** Real `Exchange<A>` is `!Freeze` (contains interior-mutable fields), so `&Exchange<A>` does not receive LLVM `readonly`, preserving both `self.perp_dexs.get(pdi)` and `self.perp_dexs.get(Pdi(0))` length checks across `drop_in_place<L1Error>`.
2. **HIP-3 check (`self.deployer.is_some() & self.sub.is_some()` in `PerpDex::check_hip3`):** Matches node #115 branch-weight structure (`select i1` -> 75% / 66.67% combined reachability), keeping `dex` in `rbp`, `main_dex` in `r13`, `updater` in `r12`, and placing the `BTreeMap::IntoIter::dying_next` cleanup loop at the bottom before `ret`.
3. **Multiplier helper (`let is_usdc = ...; if is_usdc { 1.0 } else { ... }` in `ext::PerpMeta::px_mult_from_px`):** Preserves the non-tail-duplicated `[rsp+0xc0]` reload block (`2c501cf`) and `.rodata` `"HYPE"`/`"PURR"` operand order (`mov edx, ["HYPE"]; cmp edx, [rcx]`).
4. **ThinLTO CGU separation (`pub mod apply`, `pub mod drop_users` with `weight()` stubs, `SINK` pointer-escape stores in `apply_oracle_update`, and `main()` calling `apply_oracle_update(black_box(true), ...)`):** Keeps `apply_oracle_update`, `drop_in_place<L1Map<usize, Decimal>>`, `drop_in_place<L1Error>`, and `dying_next` out-of-line in separate CGUs with matching internal fastcc and non-tail `_rjem_sdallocx` call ABI (without any `unsafe` code).
5. **Stand-in callees and types:** `Oracle::px_fresh`, `L1Map<usize, Decimal>::insert`, and `Exchange<A>::apply_oracle_update` are `#[inline(never)]` ABI stand-ins; `Exchange<A>`, `PerpDex`, `PerpMeta`, `PerpAssetInfo`, `Hip3Sub`, `Plan`, `Updater`, `Time`, and `L1Error` carry only the observed field offsets/tags and opaque padding. `Decimal::from_f64` and `base2_to_decimal` come directly from repo-vendored `rust_decimal-1.36.0`.

Relocation closure (all `55 / 55` fields per twin verified in [`records.json`](records.json)):
- **15 `PLT32` (`kind=4`):**
  - `drop_in_place<L1Error>` (6× across 3 CGU copies: `0x44e0810` [4×], `0x2c94f00`/`0x5630000` [1×], `0x42320d0` [1×]) — stand-in enum drop.
  - `NodeRef::search_tree<usize, usize>` (`0x35bd660`), `VecDeque<(usize, usize)>::binary_search_by` (`0x45547e0`), `rust_decimal::decimal::base2_to_decimal` (`0x5c43c60`), `IntoIter<usize, Decimal>::dying_next` (`0x2447830` / `0x51da3a0`), `drop_in_place<L1Map<usize, Decimal>>` (2×, `0x2c81bc0` / `0x5620510`) — verified FDEs in node #115.
  - `L1Map<usize, Decimal>::insert` (`0x2dc25d0` / `0x4dd6150`) and `Exchange<A>::apply_oracle_update` (`0x2c509b0` / `0x55bef10` / `0x55c0010`) — **stand-in interfaces only**.
  - `_Unwind_Resume@plt` (`0x63f0a50`) — external libunwind PLT thunk.
- **12 `GOTPCREL` (`kind=9`, every slot verified in `.rela.dyn` `R_X86_64_RELATIVE`):**
  - `Oracle::px_fresh` (`0x64e78b0 -> 0x38bb170`) — **stand-in interface only**.
  - `_rjem_sdallocx` (`0x64df4a0 -> 0x635de30`) and `round` (`0x64e1890 -> 0x63efe40`) — extern C jemalloc/libm ABI symbols.
  - `core::option::unwrap_failed` (`0x64df830`), `core::result::unwrap_failed` (2×, `0x64df6a0`), `panic_const_{add,mul,sub}_overflow` (`0x64df520`, `0x64df870`, `0x64df848`), `panic_in_cleanup` (3×, `0x64df4c0`) — Rust sysroot panic symbols.
- **28 `PC32` (`kind=2`, every byte verified in `.rodata` / `.data.rel.ro`):**
  - 13× IEEE-754 float / SSE conversion constants (`-1.0`, `1.0` [3×], `u64->f64` `punpckldq`/`subpd` [2× each], `u64::MAX`, `2^63`, `max_lt_2^64` [2×]) — byte-identical between compiled object and node #115.
  - 7× static tables/literals: `DECIMAL_DIVISORS[0..7]` (`0x5ed748` / `0x91b7c0`, 56 B), `"HYPE"` (`0x459f10`), `"PURR"` (`0x45a1e8`), `Decimal::ZERO` mantissa (`0x4553c4`/`0x4553cc`), `"called `Result::unwrap()` on an `Err` value"` (2×, `0x7d3212`) — byte-identical between compiled object and node #115.
  - 2× `<L1Error as Debug>::vtable` (`0x648c5f8`, drop `0x44e0810`, size `0x70`, align `0x10`, fmt `0x46ef6d0`).
  - 6× `core::panic::Location` structs across 4 source locations (`l1/src/perp_meta.rs:163:38` at `0x64768a8`, `l1/src/asset/pdi.rs:32:14` [2×] at `0x644d990`/`0x64aa638`, `l1/src/dex_registry/clearinghouses.rs:11:29` [2×] at `0x648b990`, `l1/src/perp_meta.rs:287:28` at `0x6478258`).

Two-build determinism & negative controls (recorded in [`offline.log`](offline.log)):
- Two clean isolated offline builds produced byte-identical `bodies.bin` (`4,450 B`) and `records.json`.
- Exhaustive single-byte corruption across all `2,005 × 3 = 6,015` non-relocation bytes rejected.
- Truncated/extended extent, deleted/empty relocations, cross-twin `SimAux`/`LiveAux` swap (`+0x7c0` vs `+0x1330`), `.rodata` constant flip, panic `Location` flip, GOT target mutation, `.eh_frame` CFA/LSDA object flips, `unwind_registry` verdict/size mismatches, LFS pointer stub, wrong node SHA-256, and two compiled source-level mutations (`LiveAux([u8; 0xb78])` and `px_dec = 5u8 - sz_dec`) all rejected.

## Results and limitations

- **Matched `.text` coverage:** `6,675 / 6,675 B` across 3 complete FDEs (`3 × 2,225 B`), `6,015 / 6,015` non-relocation bytes equal (`0` diffs), `6,077 / 6,675` raw-equal bytes, `165 / 165` relocation fields (`55 × 3`) bound and verified.
- **Unwind verification (`tools/unwind_compare_115.py` & `tools/unwind_registry.py`):**
  - `0x2c4fe30` (`SimAux`): `equal` (`e3c6d09d201d10ac`, FDE `84 B`, LSDA `93 B`, `14` call sites).
  - `0x55bd810` (`LiveAux`): `equal` (`e3c6d09d201d10ac`, FDE `84 B`, LSDA `93 B`, `14` call sites).
  - `0x55be0d0` (`SimAux`): `equal` (`e3c6d09d201d10ac`, FDE `84 B`, LSDA `93 B`, `14` call sites).
- **Limitations:** Three domain callees (`Oracle::px_fresh`, `L1Map::insert`, `apply_oracle_update`) and `L1Error` remain stand-ins, `core::panic::Location` entries refer to local harness paths rather than `l1/src/...`, and `bodies.bin` holds unplaced relocatable object code rather than a linked image. No progress gate is requested (`exchange.gates.identity` stays `false`).
- **Next concrete question:** Reconstruct the `4,344 B` `Exchange<A>::apply_oracle_update` 3-twin callee family (`0x2c509b0`, `0x55bef10`, `0x55c0010`) and caller action dispatch (`0x2c4d2f0`, `0x55b93f0`, `0x55b8420`).
