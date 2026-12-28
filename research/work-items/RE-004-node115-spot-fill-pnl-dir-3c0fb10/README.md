# RE-004 #3908: Spot fill closed-PnL & direction helper (`0x3c0fb10`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x3c0fb10..0x3c0fe7c` (**876 B**, `NO-LSDA`, `assets` / `#3908`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Caller |
|---|---:|---:|---:|---|---|
| `0x3c0fb10..0x3c0fe7c` | 876 B | **788 / 788 (100.00%)** | 22 / 22 exact | **59 / 59 B CFI exact**, `NO-LSDA` | Sole GOT caller `0x545ef0f` via GOT `0x64e9618` inside `0x545eaf0..0x545fa29` |

## Behaviour

Given `FillArgs` (`entry_ntl: Option<u64>` at `+0x00`, `meta: &SpotMeta` at `+0x10`, `spot: usize` at `+0x18`, `px: Option<NonZeroU64>` at `+0x20`, `sz: u64` at `+0x28`, `total_wei: u64` at `+0x30`, `side: Side` at `+0x54`), returns `(f64, &'static str)` via `sret` (`rbx`):

1. Always maps `Side::Bid -> "Buy"` (`0x7bb4d2`, len 3) and `Side::Ask -> "Sell"` (`0x459fc0`, len 4). For buys or `entry_ntl == None`, returns `0.0` immediately.
2. Indexes `meta.spot_infos[spot]` (`l1/src/spot_meta.rs:590:25`), returns `0.0` if `entry_ntl == 0`, converts `sz` to base wei via `SpotMeta::checked_sz_to_wei` (`0x3c4b1a0`), computes `frac = (sz_wei as f64) / (total_wei as f64)` (returning `0.0` if `total_wei == 0`, `sz_wei == None`, or `entry_ntl >= u64::MAX / 100`).
3. Computes `sell_ntl` (`0` when `px == None`, else `quote_token_scale(px, spot) * sz` rejecting `None`, overflow, or `>= i64::MAX`), scales `cost_ntl = finite_clamp(entry_ntl as f64 * frac, i64::MIN as f64, i64::MAX as f64) as i64`, and subtracts via `SignedNtl::sub` (alerting `overflow_event` `0x4524e40` at `l1/src/qtys/impl_ntl.rs:16:1` and saturating on overflow).
4. For USDC quote (`quote == 0`), scales non-zero `pnl_quote` by `1e-8` (`0x458cd0`). For non-USDC quotes, looks up `quote` in `meta.quote_scales` (`Map::Small` `VecDeque::binary_search_by` `0x45547e0` / `Map::Large` `BTreeMap::get` `0x39005c0`, falling back to `SpotMeta::usdc_wei_per_base_sz` `0x3c49360`), converts `pnl_quote.unsigned_abs()` via `leg_rounded` (`0x4217e60`), checks `i64::try_from(abs_usdc).unwrap()` (`l1/src/qtys/mod.rs:847:1`), restores sign, and divides non-zero results by `1e8`.

## Verified Relocations (`22 / 22`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x080` | `R_X86_64_GOTPCREL` | `0x64e4ed8` | GOT -> `0x3c4b1a0` `SpotMeta::checked_sz_to_wei` |
| `+0x0c9` | `R_X86_64_GOTPCREL` | `0x64e7ae8` | GOT -> `0x3c4a040` `SpotMeta::quote_token_scale` |
| `+0x112` | `R_X86_64_PC32` | `0x451210` | 8 B SSE2 `u64->f64` exponent pair |
| `+0x11e` | `R_X86_64_PC32` | `0x450170` | 16 B SSE2 `u64->f64` bias pair |
| `+0x185`, `+0x193` | `R_X86_64_PC32` | `0x459360` | 8 B `f64` `9223372036854775808.0` (`2^63`) |
| `+0x1a0` | `R_X86_64_PC32` | `0x458e50` | 8 B `f64` `9223372036854774784.0` (`0x43dfffffffffffff`) |
| `+0x1f8` | `R_X86_64_PLT32` | `0x39005c0` | `BTreeMap::<usize, u64>::get` |
| `+0x217` | `R_X86_64_PLT32` | `0x45547e0` | `VecDeque::<(usize, u64)>::binary_search_by` |
| `+0x25e` | `R_X86_64_GOTPCREL` | `0x64e7168` | GOT -> `0x3c49360` `SpotMeta::usdc_wei_per_base_sz` |
| `+0x279` | `R_X86_64_PLT32` | `0x4217e60` | `leg_rounded` |
| `+0x2bd` | `R_X86_64_PC32` | `0x6476738` | `Location` `l1/src/qtys/impl_ntl.rs:16:1` |
| `+0x2cc` | `R_X86_64_GOTPCREL` | `0x64e4ea8` | GOT -> `0x4524e40` `overflow_event` |
| `+0x2ee` | `R_X86_64_PC32` | `0x458cd0` | 8 B `f64` `100000000.0` (`1e8`) |
| `+0x303` | `R_X86_64_PC32` | `0x459fc0` | 4 B `"Sell"` |
| `+0x30a` | `R_X86_64_PC32` | `0x7bb4d2` | 3 B `"Buy"` |
| `+0x337` | `R_X86_64_PC32` | `0x6476678` | `Location` `l1/src/spot_meta.rs:590:25` |
| `+0x343` | `R_X86_64_GOTPCREL` | `0x64df620` | GOT -> `0x1680cbf` `core::panicking::panic_bounds_check` |
| `+0x34a` | `R_X86_64_PC32` | `0x7bc44d` | 43 B `"called \`Result::unwrap()\` on an \`Err\` value"` |
| `+0x351` | `R_X86_64_PC32` | `0x6478138` | `<TryFromIntError as Debug>` vtable (`fmt` -> `0x3b829b0`) |
| `+0x358` | `R_X86_64_PC32` | `0x6476588` | `Location` `l1/src/qtys/mod.rs:847:1` |
| `+0x368` | `R_X86_64_GOTPCREL` | `0x64df6a0` | GOT -> `0x1680c30` `core::result::unwrap_failed` |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16` (`0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, GOT caller, and 788 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-004-node115-spot-fill-pnl-dir-3c0fb10/verify.py
  python3 -O -B -m unittest tests/test_spot_fill_pnl_dir_3c0fb10_115.py
  ```
