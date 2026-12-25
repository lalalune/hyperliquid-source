# RE-002 #11389 (vendored-crates-p20): rust_decimal 1.36.0 Display for Decimal and to_str_internal

Status: **2 new windows, 1,924 B, equal outside relocation fields, 1,828 raw-equal**: 0x5c43040
`rust_decimal::str::to_str_internal` (1,541 B, 1,475 raw-equal) and 0x5c449c0 `<Decimal as Display>::fmt` (383 B,
353 raw-equal). Published-crate code, registered with dependency `vendored-crates` under component `foundation`; no
first-party credit and no gate change.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the harness is compiled, never run.
Addresses are linked ELF virtual addresses, ends exclusive. Raw commands and outputs: [offline.log](offline.log).

## Background

RE-002-node115-rust-decimal-display-source reproduced the 1,541-byte digit worker from a plain (no LTO) rlib build of
rust_decimal with default features off and arrayvec 0.7.6, but its Display wrapper was 397 bytes against 383, and it
registered no window.

## Implementation and comparison

[harness](harness) formats a Decimal with `{}` and `{:.4}` (rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks,
jemalloc; rust_decimal 1.36.0 with `default-features = false`, arrayvec 0.7.6, num-traits 0.2.19; Cargo.lock seeded from
RE-007-node115-oracle-decimal). [build.sh](build.sh) builds it into a new directory. [census.py](census.py) (copied
from RE-002-i11389-p20-hardfork-name) takes the same-name, same-length bodies from two fresh builds, requires exactly
one relocation-qualified fit per target, writes [bodies.bin](bodies.bin), [records.json](records.json) and
research/byte-windows/dep-p20-decimal-display.json, and without options recomputes every result from the committed files.

| Target | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| 0x5c43040 | 1,541 | 1,475 | `rust_decimal::str::to_str_internal` |
| 0x5c449c0 | 383 | 353 | `<rust_decimal::Decimal as core::fmt::Display>::fmt` |

All 27 relocation symbols resolve consistently across the two functions; the direct call at 0x5c449ef from the
wrapper lands on 0x5c43040, the to_str_internal record.

## Controls (offline.log)

| Build change | to_str_internal | Display::fmt |
| --- | --- | --- |
| this harness | 1,541, fits | 383, fits |
| arrayvec 0.7.9 | 1,558, no fit | 383, fits |
| rust_decimal default features (serde, std) | 1,541, fits | 384, no fit |

So the node build of rust_decimal 1.36.0 uses arrayvec 0.7.6 code (an arrayvec version with the same ArrayString
code would do too) and has the `std` feature off (or a feature set that compiles Display the same way).

## Unknowns

Whether arrayvec 0.7.4 or 0.7.5 compile the same; which crate disables the rust_decimal default features. rust_decimal
1.36.0 is MIT; no crate source is copied here.
