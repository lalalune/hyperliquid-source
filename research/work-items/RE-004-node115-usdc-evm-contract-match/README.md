# RE-004: node #115 USDC EVM-contract setter twins (`0x55c86c0`, `0x55c8120`, `0x2c552f0`)

- Component ID: `assets` (`#3908`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read strictly as data and never executed.
- Source commit / reference commit: `origin/main` `583c398321862fd0ee66628430f8a365259fa148`.
- Claim status: **observation** for ELF virtual addresses, `.eh_frame` FDE bounds/CFI programs, machine-code bytes, relocation field resolutions, `.rodata` strings/constants, and `.data.rel.ro` panic `Location` records (`l1/src/spot_meta.rs:119:33`, `:125:37`, `once.rs:219:20`); **inference** for harness type/field/function names, stand-in error enum variant count (`418`), and the semantic interpretation of `usdc_evm_locked`.
- Scope included and excluded:
  - **Included**: full clean-room relocation-qualified reconstruction of three complete 1,439-byte functions (**4,317 B** total):
    1. `0x55c86c0..0x55c8c5f` (`1,439 B`, upgrades existing `extent-mismatch` row `node115-fp-orderbook-p03-usdc-evm-contract-55c86c0` in `research/byte-windows/fp-orderbook-p03.json`, preserving the superseded `1,450 B` candidate from `RE-004-node115-usdc-evm-contract-55c86c0` verbatim in `prior_candidate`).
    2. `0x55c8120..0x55c86bf` (`1,439 B`, exact `ExchCompact` twin registered in `research/byte-windows/re-004-usdc-evm-contract-twins-115.json`).
    3. `0x2c552f0..0x2c5588f` (`1,439 B`, exact `ExchCompact` twin registered in `research/byte-windows/re-004-usdc-evm-contract-twins-115.json`).
  - **Excluded**: `.rodata` data-object windows (`0x92a21f`, `0x92a240`), stand-in callee bodies (`0x3bfa910`, `0x3bf4fa0`, `0x45584b0`), and any `assets.gates.identity` change (`identity` stays `false`).

## Reproduce

Run completely offline from the repository root with `rustc +1.95.0` (`x86_64-unknown-linux-gnu` target installed) and no network access (empty `CARGO_HOME`; all 6 crates come from repo-vendored paths under `src/*/vendor/`):

```sh
(cd research/work-items/RE-004-node115-usdc-evm-contract-match && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-004-node115-usdc-evm-contract-match/verify.py --rebuild --controls
python3 -B research/work-items/RE-004-node115-usdc-evm-contract-match/verify.py --controls
python3 -B tools/run_tests.py --only tests/test_assets_usdc_evm_contract_55c86c0_115.py tests/test_assets_usdc_evm_contract_match_115.py
```

Key input/output digests:
- `artifacts/node/115/hl-node`: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- `harness/Cargo.lock`: `5f1340fe7af5f433550912203080829683bc645dc01e826fb61d4e76032b67b7` (`0` `registry+` entries)
- `harness/l1/src/spot_meta.rs`: `96abf390117157596ff71c36f40546ffe7c58aba1a7c5fa852430089565e31c2`
- `bodies.bin` (`2,878 B`): `3250a8e277e759ea289ac212cb3a55a5b3502012ce613e13a8c84bcac31dd582`
- Raw verifier output is stored verbatim in [offline.log](offline.log).

## Evidence

All addresses are link-time ELF virtual addresses in `.text` (exclusive ends), validated against `.eh_frame` FDE extents:

| Window ID | Target VA Range | Bytes | Raw Equal | Non-Reloc Equal | Relocs | Unwind (`unwind_compare_115.py`) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-fp-orderbook-p03-usdc-evm-contract-55c86c0` | `0x55c86c0..0x55c8c5f` | 1,439 | 1341 / 1,439 | 1327 / 1327 (0 diffs) | 28 (112 B) | `equal` (`range/cfa/cie/personality/lsda/types`) |
| `node115-re004-usdc-evm-contract-55c8120` | `0x55c8120..0x55c86bf` | 1,439 | 1341 / 1,439 | 1327 / 1327 (0 diffs) | 28 (112 B) | `equal` (`range/cfa/cie/personality/lsda/types`) |
| `node115-re004-usdc-evm-contract-2c552f0` | `0x2c552f0..0x2c5588f` | 1,439 | 1331 / 1,439 | 1327 / 1327 (0 diffs) | 28 (112 B) | `equal` (`range/cfa/cie/personality/lsda/types`) |

### Observed behavior and layout

- **Two Exchange struct layouts** differing by a constant `0xb70`-byte stride between `sc` (`+0x80`) and the trailing fields:
  - `Exch` (`0x55c86c0`): `totals` `IndexMap<Address, Totals>` at `+0x14d8`, `usdc_evm_locked: u64` at `+0x4dd8`.
  - `ExchCompact` (`0x55c8120`, `0x2c552f0`): `totals` at `+0x968`, `usdc_evm_locked: u64` at `+0x4268`.
  - All three functions are listed under `assets` in `RE-001-node115-l1-margin-closure/held.tsv` and share the exact `312`-instruction body (`frame = 0xa8`, no LSDA, 28 relocations).
- **Exact root causes closing the prior `1,450 B` -> `1,439 B` mismatch**:
  1. **Zero-address / expression return shape**: constructing `let zero = Address(Default::default())` with expression-based `if/else` (no early `return Err(...)` dropping `zero` separately) preserves all three `Error::Msg` blocks unmerged, places `zero` at `[rsp+0x90]`, and keeps the fresh zeroing `pxor` at `+0x4e3`.
  2. **Block placement (`PANIC1` at `+0x0ae`, `UNSET` at `+0x0bb`, `SCAN` at `+0x16c`, `frame = 0xa8`) and loop tag test (`+0x19c: test byte ptr [rax+rsi-1], 1; je 0x190`)**: binding `let tokens = self.sc.tokens.as_slice(); let it = tokens.iter(); if it.len() != 0 { for t in it { ... } if self.usdc_evm_locked != 0 { ... } }` before `Sc::token_info(tokens)` loads `ptr` (`rax`) before `len` (`rcx`), lets `SimplifyCFG` thread the `len == 0` guard into `unwrap_failed` at `+0x0ae`, and keeps the post-loop lock check between the loop header and body in IR layout so SelectionDAG emits `TEST8mi ..., 1; JE` instead of `CMP8mi ..., 1; JNE`.
  3. **Stack coloring (`[rsp+0x20]` reused for token key `0u64`)**: factoring `Sc::user_state(&self, user: Address) -> &UserSpot` ends the address argument lifetime before `UserSpot::balance(0)`.
  4. **Error enum niche (`0xee` / `0x1a2`)**: 418-variant `Error` enum with `Small(u8)`, `E0..=E236`, `Msg(&'static str)` (`0xee`), `F0..=F178` (`Ok(())` niche `0x1a2`).
  5. **Exact panic locations**: `harness/l1/src/spot_meta.rs` places `tokens.first().unwrap()` at `l1/src/spot_meta.rs:119:33` (`0x64768d8`) and `self.tokens.first_mut().unwrap()` at `l1/src/spot_meta.rs:125:37` (`0x64768f0`).

### Relocations and referent classification

Every relocation field across all 3 models is recorded in [records.json](records.json): 14 `R_X86_64_PC32` (`.rodata` `[0x22; 16]` constant `0x450f20`, 3 error strings, 3 panic `Location` records, `LazyLock` vtable `0x6476b20`, and `EMPTY_USER` + `Once` at `0x64fd958`/`0x64fd9a8`), 10 `R_X86_64_PLT32` direct calls, and 4 `R_X86_64_GOTPCREL` indirect calls (note `0x2c552f0` points to CGU copies `0x2b6e540`, `0x26fe6d0`, `0x26f6bd0` and identical string literals `0x60e626`, `0x60e605` in `.rodata`).

| Harness symbol | Node #115 VA (`0x55c86c0`/`0x55c8120`) | Call kind | Registry entry | Harness callee status |
| --- | --- | --- | --- | --- |
| `RawTable::find` | `0x4eff000` | direct (PLT32) | `node115-rust-vendor-w5-vendored-crates-4eff000` | equal-body (316 B built vs 316 B in #115, nr_diffs=0) |
| `IndexMap::hash` | `0x4ef4560` | direct (PLT32) | `node115-w4-thinlto-vendored-crates-4ef4560` | different-body (355 B built vs 363 B in #115, nr_diffs=-1) |
| `IndexMap::get` | `0x4716cc0` | direct (PLT32) | `node115-w20-vendored-deps-4716cc0` | different-body (213 B built vs 205 B in #115, nr_diffs=-1) |
| `Entry::or_default` | `0x582c250` | direct (PLT32) | `node115-w21-ihb-582c250` | different-body (164 B built vs 164 B in #115, nr_diffs=27) |
| `l1::spot_meta::apply_delta` | `0x3bfa910` | direct (PLT32) | `node115-re004-apply-delta-assets-3bfa910` | stand-in (35 B built vs 761 B in #115, nr_diffs=-1) |
| `l1::spot_meta::hold_fits_total` | `0x3bf4fa0` | GOT 0x64e64a0 | `node115-risk-spot-hold-fits-total-3bf4fa0` | stand-in (36 B built vs 378 B in #115, nr_diffs=-1) |
| `l1::spot_meta::ring_search` | `0x45584b0` | direct (PLT32) | `node115-foundation-map-search-45584b0` | stand-in (5 B built vs 289 B in #115, nr_diffs=-1) |
| `core::option::unwrap_failed` | `0x1680c10` | GOT 0x64df830 | `node115-std-1680c10` | sysroot |
| `std::sys::sync::once::futex::Once::call` | `0x5c87d50` | GOT 0x64df9f0 | `node115-std-5c87d50` | sysroot |

## Implementation and comparison

- Independent clean-room workspace: [harness/Cargo.toml](harness/Cargo.toml), `#![forbid(unsafe_code)]` in both `l1` and `bin`, zero inline assembly, zero external registries (`harness/Cargo.lock` resolves all 6 pure-Rust crates from repo-vendored paths under `src/*/vendor/`).
- Build flags: `cargo +1.95.0 rustc -p hl_usdc_evm_bin --release --target x86_64-unknown-linux-gnu --offline --locked -- --emit=obj` with `CARGO_INCREMENTAL=0`, `RUSTFLAGS="-C linker=true -C save-temps"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `l1` `codegen-units = 256`.
- Two-build determinism: `verify.py --rebuild --controls` performs two independent clean builds in separate temporary directories with empty `CARGO_HOME` and asserts identical compiled machine-code bytes and relocation tables.
- Unwind comparison: `tools/unwind_compare_115.py` reports `result equal` (`range`, `cfa`, `cie`, `personality`, `lsda`, `types`) on all 3 targets.
- Negative and corruption controls verified by `verify.py --controls`:
  1. Exhaustive single-byte bit-flips across all `1,327 x 3 = 3,981` non-relocation bytes (all 3,981 rejected).
  2. Extent truncation (`-1 B`) and extension (`+1 B`) rejected.
  3. Dropped relocation field, shifted relocation offset (`+1`), and corrupted GOT displacement rejected.
  4. Cross-layout mismatch (`Exch` body vs `0x55c8120` and `ExchCompact` body vs `0x55c86c0`) rejected (30 struct-offset bytes differ).
  5. Corrupted `.eh_frame` FDE CFA byte rejected by `tools/unwind_compare_115.py`.

## Results and limitations

- **Metrics**: `3 / 3` target functions matched (**4,317 / 4,317 B** extent, **3,981 / 3,981** non-relocation bytes equal with **0** mismatches, **84 / 84** relocation fields bound and verified, **3 / 3** unwind records equal).
- **Limitations**:
  - Stand-in callees (`apply_delta` `0x3bfa910`, `hold_fits_total` `0x3bf4fa0`, `ring_search` `0x45584b0`) and differently-compiled vendored helpers (`IndexMap::hash`, `IndexMap::get`, `Entry::or_default`) are bound by call-site relocation and checked against their existing `#115` registry entries rather than claimed as equal-body rebuilds from this harness (`RawTable::find` `0x4eff000` is equal-body at 316 B, 0 non-reloc diffs).
  - `assets.gates.identity` is **not** requested and remains `false`.
- **Next concrete question**: register the two remaining open `assets` `.rodata` string literals (`0x92a21f` and `0x92a240`, previously blocked by `0x55c86c0` in `RE-004-node115-assets-data-objects/README.md`) in a follow-up data-objects PR.
