# RE-007 node #115: `dex-registry` perp DEX creation (`0x4469de0..0x446a859`, 2,681 B)

- **Component:** `dex-registry` (Part of `#3920`). `dex-registry.gates.identity` remains `false`; no gate change is requested.
- **Target:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, size `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- **Analysis discipline:** 100% offline static compilation and binary comparison only. Neither the captured node `#115` binary nor any compiled probe artifact is linked or executed.
- **Claim status:** Observation for `#115` bytes, ELF `.eh_frame`/LSDA records, `.rodata` string literals, `.rela.dyn` GOT bindings, and inbound call sites; inference for reconstructed Rust source names and layout stand-ins.

## Result

`0x4469de0..0x446a859` (`2,681 B`, FDE `#81303` at `0x12a4db0`, CIE at `0x103d604`, LSDA at `0x33a7e8`) is the **sole previously uncompared function** in the `dex-registry` binary inventory (`RE-007-node115-dex-registry-binary-inventory`, `open.tsv` and `unwind-open.tsv`). Rebuilt offline from clean-room Rust (`probe/create_perp_dex.rs`, `#![forbid(unsafe_code)]`, zero inline asm, zero external crates) with `rustc 1.95.0 (59807616e 2026-04-14)` for `x86_64-unknown-linux-gnu`:

| Metric | Measured Result |
| --- | --- |
| Target window | `0x4469de0..0x446a859` (`2,681 B`) |
| Compiled extent | `2,681 / 2,681 B` (`495 / 495` instructions, `sub rsp, 0x9c8`) |
| Non-relocation bytes equal | **`2,533 / 2,533` (`100.00%`, `0` diffs)** |
| Raw-equal bytes | `2,537 / 2,681` (`94.63%`, unplaced relocatable object) |
| Relocation fields bound | **`37 / 37`** (`148 B`: `5` `.rodata` `PC32`, `9` `PLT32`, `23` `GOTPCREL`) |
| Unwind (`tools/unwind_compare_115.py`) | **`result equal`** (exact range, CFA, CIE, personality, LSDA, types) |
| Two-build determinism | **Byte-identical** across two fresh temporary build directories |
| Inbound callers verified | `6 / 6` indirect calls via GOT `0x64e7c28 -> 0x4469de0` (`0x2c45769`, `0x2c46d22`, `0x55a7d95`, `0x55a92d5`, `0x55aac25`, `0x55abcf5`) |

## Build Flags

Standard release + overflow-checks + ThinLTO flags with zero `-Z` flags, zero `RUSTC_BOOTSTRAP`, and zero custom LLVM pass arguments:

1. Support rlib (`probe/support.rs`):
   `rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 --crate-name=support --crate-type=rlib probe/support.rs`
2. Main ThinLTO object (`probe/create_perp_dex.rs`):
   `rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=/usr/bin/true --crate-name=dex_create --extern support=libsupport.rlib probe/create_perp_dex.rs`

## Observed Behavior (`0x4469de0`)

`create_perp_dex(reg: &mut Reg, args: CreateArgs) -> Result<Slot, L1Error>` validates a HIP-3 perp DEX creation request inside a local builder closure and constructs a new `(PerpDex, Clearinghouse)` slot:

1. Rejects if `reg.pds.len() > 1999` (`L1Error::Custom("too many perp DEXs")`).
2. Checks one-DEX-per-deployer constraint via `check_deployer` (`0x446b170`).
3. Bounds `full_name.len() <= 100` (`L1Error::NameTooLong`, discriminant `0x158`).
4. Bounds `collateral_token < spot_meta.tokens.len()` (`L1Error::InvalidToken`, `0xfa`).
5. When `flag` (HIP-3 outcome/growth mode) is set, rejects `Chain::Mainnet` (`0x91`) and `collateral_token != 0` (`0x101`).
6. Collects status-zero quote tokens from `spot_meta.quote_tokens` (`Vec<Token>::from_iter`, `0x3d71740`) and rejects unsupported collateral (`"Collateral asset not supported"`).
7. Validates short DEX name via `0x446ab10`, mapping errors through `0x446a860`.
8. Checks `1 <= full_name.len() <= 50`, formatting `"Perp DEX full name can be at most {max_len} characters long"` on failure.
9. Checks duplicate DEX name via `0x446a8e0` (`"duplicate perp DEX name"`).
10. Verifies `pdi = reg.pds.len() == reg.chs.len()` (`"unexpected"`), inserts `oracle_updater` into `sub_deployers[SubAction::OracleUpdater]` when present (`0x3cc80a0`, `0x3f195e0`, `0x3901520`), constructs `Hip3Schema` + `DexCreationInfo`, creates `Clearinghouse` (`0x447edf0`) and empty `PerpDex` (`FundingTracker::new`, `0x44d9510`), and returns `Slot::new` (`0x38b4bf0`).

## All 37 Bound Relocations

All `5 / 5` `.rodata` string payloads match byte-for-byte between the compiled object and `#115`. Of the `19` distinct internal `.text` callees, **`18 / 19` are already registered windows** on `main`; only `0x447edf0` (`Clearinghouse::new`, `2,904 B`) remains unmatched in `#115`.

| # | Offset | Kind | Addend | Role | `#115` Target / GOT | Registered Window / Content |
| ---: | ---: | --- | ---: | --- | --- | --- |
| 0, 13, 18, 23 | `+0x07c`, `+0x4fb`, `+0x5e9`, `+0x73c` | `GOTPCREL` (9) | `-4` | `_rjem_malloc` | `0x64df480 -> 0x6355830` | `node115-native-w3-tls-0315` |
| 3, 4, 5, 7, 12, 34, 35 | `+0x15e`, `+0x233`, `+0x24a`, `+0x438`, `+0x4ea`, `+0xa53`, `+0xa6d` | `GOTPCREL` (9) | `-4` | `_rjem_sdallocx` | `0x64df4a0 -> 0x635de30` | `node115-native-w3-tls-0320` |
| 1 | `+0x08f` | `PC32` (2) | `-4` | `.rodata` string | `0x7d22f8` | `"too many perp DEXs"` (18 B exact) |
| 2 | `+0x11a` | `GOTPCREL` (9) | `-4` | `check_deployer` | `0x64e7c58 -> 0x446b170` | `node115-fp-dex-registry-identity-446b170` |
| 6 | `+0x3e5` | `PLT32` (4) | `-4` | `Vec<Token>::from_iter` | `0x3d71740` | `node115-l1-quote-keys-3d71740` |
| 8 | `+0x446` | `GOTPCREL` (9) | `-4` | short-name rule | `0x64e5fe8 -> 0x446ab10` | `node115-fp-dexreg-perp-dex-name-rule-446ab10` |
| 9 | `+0x484` | `GOTPCREL` (9) | `-4` | `usize::fmt` | `0x64df6c8 -> 0x1689420` | `node115-std-1689420` |
| 10 | `+0x493` | `PC32` (2) | `-4` | `.rodata` fmt template | `0x436b93` | `"\x22Perp DEX full name can be at most \xc0\x10 characters long\0"` (54 B exact) |
| 11 | `+0x4a9` | `GOTPCREL` (9) | `-4` | `alloc::fmt::format_inner` | `0x64df6e8 -> 0x141e3a0` | `node115-thinlto-141e3a0` |
| 14 | `+0x50e` | `PC32` (2) | `+10` | `.rodata` string tail | `0x7d22d1` | `"et not supported"` (16 B exact) |
| 15 | `+0x519` | `PC32` (2) | `-4` | `.rodata` string | `0x7d22c3` | `"Collateral asset not supported"` (30 B exact) |
| 16 | `+0x537` | `PLT32` (4) | `-4` | `DexNameError -> L1Error` | `0x446a860` | `node115-fp-dex-registry-identity-446a860` |
| 17 | `+0x5d4` | `GOTPCREL` (9) | `-4` | duplicate-name check | `0x64e7d18 -> 0x446a8e0` | `node115-i3924-label-collision-446a8e0` |
| 19 | `+0x5fc` | `PC32` (2) | `-4` | `.rodata` string | `0x7d22e1` | `"duplicate perp DEX name"` (23 B exact) |
| 20 | `+0x692` | `PLT32` (4) | `-4` | `L1Map::entry` | `0x3cc80a0` | `node115-foundation-subdeployer-entry-3cc80a0` |
| 21 | `+0x69f` | `PLT32` (4) | `-4` | `L1Entry::or_default` | `0x3f195e0` | `node115-w20-fp-base-node-forks-foundation-3f195e0` |
| 22 | `+0x6af` | `PLT32` (4) | `-4` | `BTreeMap::insert` | `0x3901520` | `node115-coll-w12-3901520` |
| 24 | `+0x8f8` | `GOTPCREL` (9) | `-4` | `Clearinghouse::new` | `0x64eaaa0 -> 0x447edf0` | unmatched (`2,904 B`) |
| 25 | `+0x906` | `GOTPCREL` (9) | `-4` | `FundingTracker::new` | `0x64eaaa8 -> 0x44d9510` | `node115-i3916-funding-tracker-new-44d9510` |
| 26 | `+0x945` | `GOTPCREL` (9) | `-4` | `memcpy` | `0x64df508 -> dyn:memcpy` | dynamic `.dynsym` (`R_X86_64_GLOB_DAT`) |
| 27 | `+0x9d8` | `PLT32` (4) | `-4` | `Slot::new` | `0x38b4bf0` | `node115-fp-dexreg-slot-new-38b4bf0` |
| 28, 29 | `+0x9f2`, `+0xa02` | `GOTPCREL` (9) | `-4` | `RawVec::handle_error` | `0x64df498 -> 0x141e264` | `node115-std-141e264` |
| 30 | `+0xa14` | `PLT32` (4) | `-4` | `drop_in_place::<Ch>` | `0x44e2fc0` | `node115-p06-clearinghouse-drop-44e2fc0` |
| 31, 33 | `+0xa1c`, `+0xa34` | `GOTPCREL` (9) | `-4` | `panic_in_cleanup` | `0x64df4c0 -> 0x1680cab` | `node115-std-1680cab` |
| 32 | `+0xa2c` | `PLT32` (4) | `-4` | `drop_in_place::<L1Map<SubAction, BTreeSet<User>>>` | `0x44e4fc0` | `node115-alt-l1map-ops-44e4fc0` |
| 36 | `+0xa75` | `PLT32` (4) | `-4` | `_Unwind_Resume@plt` | `0x63f0a50` | ELF `.plt` |

## Stand-ins, Limits, and Scope Notes

- **Stand-in callees and layout types (`probe/support.rs`):** `Ch`, `FundingTracker`, `Pd`, `SpotMeta`, `L1Error`, `L1Map`, `Ctx12`, `Extra48`, and the out-of-line callees (`check_deployer`, `check_name_res`, `check_dup_name`, `ch_new`, `funding_new`, `local_name_err`, `local_slot_new`) are ABI/layout stand-ins whose bodies are not claimed to match `#115`; `18 / 19` internal `.text` callees already have independent registered windows on `main`.
- **Allocator symbol shim (`jemalloc_shim` in `probe/support.rs`):** Declares `extern "C"` `_rjem_malloc`, `_rjem_mallocx`, and `_rjem_sdallocx` in `GlobalAlloc` so `rustc +1.95.0 --target=x86_64-unknown-linux-gnu` emits identical jemalloc GOT relocations offline on both Linux x86-64 and macOS arm64 hosts without requiring a cross-C toolchain. `probe/create_perp_dex.rs` itself is `#![forbid(unsafe_code)]`, and compiled objects are never linked or executed.
- **Unplaced relocatable object:** `bodies.bin` stores the raw relocatable bytes emitted by `rustc` (no target relocation displacements copied into `bodies.bin`).
- **Remaining unmatched `dex-registry` function (`0x2703230`):** The other open function in `RE-007-node115-dex-registry-binary-inventory`, `0x2703230` (`vec::IntoIter<Order>::fold`, `1,969 B` vs `1,974 B` existing candidate), remains parked outside this packet because pre-LTO `LICM` hits 86 `MemoryDef`s past LLVM's default `-memssa-check-limit=100` and is not reproducible without non-standard LLVM flags.

## Reproduce

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-create-perp-dex-4469de0/verify.py
python3 -B research/work-items/RE-007-node115-dex-registry-create-perp-dex-4469de0/verify.py --rebuild --controls
```

`verify.py` alone replays the committed `bodies.bin` and `records.json` statically without invoking `rustc`. [offline.log](offline.log) records the output of `--rebuild --controls`.
