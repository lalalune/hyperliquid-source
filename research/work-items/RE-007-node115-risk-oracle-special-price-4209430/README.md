# RE-007 #3916: Reference oracle special-price f64 converter (`0x4209430`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x4209430..0x42096c9` (**665 B**, `NO-LSDA`, `risk` / `#3916`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Caller |
|---|---:|---:|---:|---|---|
| `0x4209430..0x42096c9` | 665 B | **637 / 637 (100.00%)** | 7 / 7 exact | **48 / 48 B CFI exact**, `NO-LSDA` | Sole GOT caller `0x366f920` via GOT `0x64e8cc8` inside `0x366f900..0x366fbe4` (`node115-risk-oracle-special-duration-366f900`) |

## Behaviour

Given `(_which: u8, proposed: f64) -> Result<NonZeroU64, Error>`:

1. Decomposes the IEEE-754 `f64` (`proposed` in `xmm0`) into sign, biased exponent, and 52-bit mantissa; rejects non-finite values (`NaN`, `+/-Inf`) directly with `Err(Error::E176)` (discriminant `0xb0`), handles `+/-0.0` via `Decimal::ZERO` (`0x4553c4`/`0x4553cc` 12 zero bytes + sign bit), and converts non-zero finite values through `base2_to_decimal` (`0x5c43c60`), dropping the eagerly built `Error::E176` via the caller CGU's `drop_in_place<Error>` (`0x42320d0`) on `Some`.
2. Passes the resulting `Decimal` into `qtys::px(d, 6)` (inlined from a separate CGU preserving its distinct `drop_in_place<Error>` `0x3d57b80`), which scales by `10^6` with `Round::HalfEven` (`edx = 2, ecx = 6`) via GOT `0x64e6468 -> 0x421e9d0` (`scale_decimal`), maps any scaling error to `Err(Error::E173)` (discriminant `0xad`) after dropping the returned error through `0x3d57b80`, rejects `0` with `Err(Error::E173)`, and returns `Ok(NonZeroU64)` (discriminant `0x1a2`) after dropping the eagerly built `Error::E173` through `0x3d57b80`.

## Verified Relocations (`7 / 7`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x0c0` | `R_X86_64_PLT32` | `0x5c43c60` | `base2_to_decimal` (`node115-ovf-vendor-5c43c60`) |
| `+0x0f4` | `R_X86_64_PC32` | `0x4553c4` | 8 zero bytes (`Decimal::ZERO` tail bytes `+4..+12`) |
| `+0x0ff` | `R_X86_64_PC32` | `0x4553cc` | 4 zero bytes (`Decimal::ZERO` tail bytes `+12..+16`) |
| `+0x134` | `R_X86_64_PLT32` | `0x42320d0` | `core::ptr::drop_in_place<Error>` (`node115-i3925-error-drop-42320d0`) |
| `+0x173` | `R_X86_64_GOTPCREL` | `0x64e6468` | GOT -> `0x421e9d0` `scale_decimal` (`node115-fp-l1-scale-decimal-421e9d0`) |
| `+0x1aa` | `R_X86_64_PLT32` | `0x3d57b80` | `core::ptr::drop_in_place<Error>` (`qtys` CGU, `node115-xcopy-3d57b80`) |
| `+0x221` | `R_X86_64_PLT32` | `0x3d57b80` | `core::ptr::drop_in_place<Error>` (`qtys` CGU, `node115-xcopy-3d57b80`) |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16` (`0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, GOT caller, and 637 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-007-node115-risk-oracle-special-price-4209430/verify.py
  python3 -O -B -m unittest tests/test_risk_oracle_special_price_4209430_115.py
  ```
