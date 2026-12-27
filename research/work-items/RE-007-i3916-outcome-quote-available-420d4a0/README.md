# RE-007 #3916: outcome pair quote token & minimum available balance (`0x420d4a0`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x420d4a0..0x420d5ee` (**334 B**, FDE `#44036`, `NO-LSDA`, `risk` / `#3916`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Direct callers |
|---|---:|---:|---:|---|---|
| `0x420d4a0..0x420d5ee` | 334 B | **310 / 310 (100.00%)** | 6 / 6 exact | **58 / 58 B CFI exact**, `NO-LSDA` | `0x3c00bfb` (`0x3c00bd0`), `0x3c021dd` (`0x3c02190`) |

Previously noted as an unreconstructed stand-in (`quote_available`) in `RE-007-i3916-outcome-split-amount`.

## Behaviour

Given `(user: &Cell<User>, outcome: u64, tracker: &OutcomeTracker, spot: &SpotClearinghouse) -> Result<(usize, u64), OutcomeErr>`:

1. Looks up `outcome` in `tracker.outcomes` (an `IndexMap<u64, OutcomeSpec>` at `tracker + 0x90`, 160-byte buckets with `OutcomeSpec` at `+0x00` and key at `+0x98`, returning `Err(OutcomeErr::UnknownOutcome)` [code `4`] if absent).
2. Calls `SpotMeta::pair_unique_quote_tokens(spec, &spot.meta)` (`0x46dfab0`), which returns a 2-element array of 3-variant quote slots (tag `1` = error code at `+1`, tags `0`/`2` = quote token `usize` at `+8`). Propagates the first error encountered, or returns `Err(OutcomeErr::MismatchedQuote)` (code `15`) if the two legs' quote tokens differ.
3. Calls `pair_available([spec.tok_a, spec.tok_b], spot, user)` (`0x46de870`) using `spec.tok_a` (`+0x18`) and `spec.tok_b` (`+0x38`), returning `Ok((quote, a0.min(a1)))`.

## Verified Relocations (`6 / 6`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x05f` | `R_X86_64_PLT32` | `0x47172c0` | `indexmap::IndexMap::hash` (`node115-w3-thinlto-vendored-crates-47172c0`) |
| `+0x06f` | `R_X86_64_PLT32` | `0x3ed2280` | `indexmap::IndexMapCore::get_index_of` (`node115-w20-vendored-deps-3ed2280`) |
| `+0x0a4` | `R_X86_64_PLT32` | `0x46dfab0` | `SpotMeta::pair_unique_quote_tokens` (`node115-fp-w7-assets-46dfab0`) |
| `+0x117` | `R_X86_64_PLT32` | `0x46de870` | `pair_available` (`node115-re004-pair-available-46de870`) |
| `+0x13b` | `R_X86_64_PC32` | `0x6493b30` | `core::panic::Location` (`/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs:762:26`) |
| `+0x14a` | `R_X86_64_GOTPCREL*` | `0x64df620` -> `0x1680cbf` | `core::panicking::panic_bounds_check` (`node115-std-1680cbf`) |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2021 --crate-type=bin --crate-name=outcome_quote_available -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 -Csymbol-mangling-version=v0 --emit=obj` (`0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, callers, and 310 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-007-i3916-outcome-quote-available-420d4a0/verify.py
  python3 -O -B -m unittest tests/test_outcome_quote_available_420d4a0_115.py
  ```
