# RE-004 #3908: paired outcome side BBO reader & complement flip (`0x469f430`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x469f430..0x469f80f` (**991 B**, FDE `#87539`, `NO-LSDA`, `assets` / `#3908`).

Closes the open `927 / 991 B` extent mismatch noted in `RE-004-paired-quote-115` by combining the ThinLTO `SmallMap::first` iterator shape (`RE-006-node115-orderbook-best-prices`) with `SideMap::map / transpose / flip` and the `opposite` conversion boundary (`0x3c06980`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Direct callers |
|---|---:|---:|---:|---|---|
| `0x469f430..0x469f80f` | 991 B | **959 / 959 (100.00%)** | 8 / 8 exact | **61 / 61 B CFI exact**, `NO-LSDA` | `0x3c0933b`, `0x3c09355` (`0x3c090e0`), `0x3c4ab2c`, `0x3c4ab46` (`0x3c4a9b0`) |

## Behaviour

Given `(self: &Lookup<'_>, i: bool, row: &Side) -> Result<SideMap<Option<NonZeroU64>>, Error>`:

1. Loads the outcome side's token index from `row` (`+0x18`), looks up `meta.tokens.get(tok).unwrap()` (`l1/src/spot_meta.rs:119:33`), and requires `token.pairs` (`+0x58/+0x60`) to contain exactly one spot pair (`Err(Error::Invalid)` otherwise).
2. Fetches `book = books.get(pair)` (`l1/src/books.rs:14:16`, 288-B `Book`) and reads the best bid and ask via `SmallMap::first` (`VecDeque` ring or `BTreeMap` stepping through out-of-line `btree_map::Iter::next` at `0x37c5dd0`), converting each signed key via `NonZeroU64::new(k.unsigned_abs())`.
3. Checks `self.2.map_or(i, |p| p != pair)`. When true, converts both present prices through `opposite(self.3, pair, q, self.0)` (`0x3c06980`, GOT `0x64e4ee8`), transposes errors with bid-first precedence, and flips `[bid, ask]` to `[ask, bid]`; otherwise returns `Ok(bbo)`.

## Verified Relocations (`8 / 8`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x197` | `R_X86_64_PLT32` | `0x37c5dd0` | `btree_map::Iter::next` (`node115-w20-sysroot-mono-37c5dd0`, bid side) |
| `+0x2d0` | `R_X86_64_PLT32` | `0x37c5dd0` | `btree_map::Iter::next` (`node115-w20-sysroot-mono-37c5dd0`, ask side) |
| `+0x329` | `R_X86_64_GOTPCREL*` | `0x64e4ee8` -> `0x3c06980` | `opposite` (`RE-004-paired-quote-115`, bid leg) |
| `+0x35b` | `R_X86_64_GOTPCREL*` | `0x64e4ee8` -> `0x3c06980` | `opposite` (`RE-004-paired-quote-115`, ask leg) |
| `+0x3c8` | `R_X86_64_PC32` | `0x64768d8` | `core::panic::Location` (`l1/src/spot_meta.rs:119:33`) |
| `+0x3ce` | `R_X86_64_GOTPCREL*` | `0x64df830` -> `0x1680c10` | `core::option::unwrap_failed` |
| `+0x3d5` | `R_X86_64_PC32` | `0x647dc08` | `core::panic::Location` (`l1/src/books.rs:14:16`) |
| `+0x3db` | `R_X86_64_GOTPCREL*` | `0x64df620` -> `0x1680cbf` | `core::panicking::panic_bounds_check` |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), ThinLTO (`-Copt-level=3 -Coverflow-checks=true -Clto=thin -Ccodegen-units=256`, `0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, callers, and 959 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-004-node115-paired-side-469f430/verify.py
  python3 -O -B -m unittest tests/test_paired_side_469f430_115.py
  ```
