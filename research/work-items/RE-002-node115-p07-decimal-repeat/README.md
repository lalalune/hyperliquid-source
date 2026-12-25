# RE-002 (rust-core-p07): <[u8]>::repeat in rust_decimal 1.36.0 at 0x5c461a0

Status: **1 new window, 400 B, equal outside relocation fields, 362 raw-equal**: 0x5c461a0
`alloc::slice::<impl [T]>::repeat` for `T = u8`, the copy that rust_decimal 1.36.0 instantiates and that
`<Decimal as Display>::fmt` calls directly at 0x5c44a39. Standard-library code, registered with dependency `rust-alloc`
under component `foundation` (the component of its only caller), no first-party credit and no gate change.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the harness is compiled, never run.
Addresses are linked ELF virtual addresses, ends exclusive. Raw commands and outputs: [offline.log](offline.log).

## Observed

- 0x5c461a0..0x5c46330 is one `.eh_frame` FDE. Its body multiplies the slice length by the count with an overflow check
  (panic message length 0x11, capacity overflow), allocates, copies once, doubles with `memcpy` while the count has
  bits left, then copies the remainder. Its only direct caller found in 0x5b80000..0x5d00000 is 0x5c44a39 inside
  `<Decimal as Display>::fmt` (0x5c449c0, registered by RE-002-i11389-p20-decimal-display), which passes the one-byte
  slice at 0x9447e2.
- Its growth call goes to 0x5c45ca0, a 123-byte `RawVecInner::reserve::do_reserve_and_handle` whose element layout
  (size 1, align 1) is constant inside the body: the caller passes three arguments, not five.

## Reconstruction and comparison

[harness](harness) is a copy of the RE-002-i11389-p20-decimal-display harness (same Cargo.lock and main, only comments
changed) with one profile override in Cargo.toml: rust_decimal is compiled with 12 codegen units, everything else with
16. [build.sh](build.sh) and [census.py](census.py) are copied from that packet. census.py takes the same-name,
same-length bodies from two fresh builds, requires exactly one relocation-qualified fit per target, writes
[bodies.bin](bodies.bin), [records.json](records.json) and research/byte-windows/dep-p07-decimal-repeat.json, and without
options recomputes every result from the committed files. [sweep.sh](sweep.sh) is the codegen-unit control.

| Target | Bytes | Raw-equal | Function | Window |
| --- | ---: | ---: | --- | --- |
| 0x5c461a0 | 400 | 362 | `<[u8]>::repeat` | new |
| 0x5c45ca0 | 123 | 113 | `RawVecInner::reserve::do_reserve_and_handle` | already registered (node115-alt-decode4-5c45ca0) |
| 0x5c45d60 | 1,049 | 985 | `alloc::str::join_generic_copy` | already registered (node115-w2-thinlto-5c45d60) |
| 0x5c449c0 | 383 | 353 | `<Decimal as Display>::fmt` | already registered (p20) |
| 0x5c43040 | 1,541 | 1,475 | `rust_decimal::str::to_str_internal` | already registered (p20) |

The four registered functions are kept as evidence records only: the same build reproduces them, and all 41
relocation symbols of the five bodies resolve to one #115 address each (the call from repeat lands on 0x5c45ca0).

## Control: codegen units (offline.log)

| rust_decimal codegen-units | repeat | do_reserve | join | Display | to_str_internal |
| ---: | --- | --- | --- | --- | --- |
| 16 (p20 setting) | 411, no fit | 142, no fit | 1,060, no fit | fits | fits |
| 12 | fits | fits | fits | fits | fits |
| 8 | 411, no fit | 142, no fit | 1,060, no fit | fits | fits |
| 6 | fits | fits | fits | fits | fits |
| 4 | 411, no fit | 142, no fit | 1,060, no fit | fits | fits |
| 2 | 400, not qualified | fits | fits | fits | 1,462, no fit |

## Inference and unknowns

- Inference: at 16 codegen units the 142-byte `do_reserve_and_handle` takes the element layout as arguments, and its
  callers (`repeat`, `join_generic_copy`) sit in other units. At 12 or 6 the partition lets LLVM specialise it to the
  one-byte layout, which shortens all three bodies to the #115 lengths. The partition was not traced item by item.
- Unknown: the codegen-unit count the node build really used for rust_decimal. 12 and 6 both reproduce all five
  bodies. 12 is recorded as the recipe only because it is the first fitting value below 16. Another setting that
  yields the same partition (another feature set or workspace profile) would explain the bodies equally.
- Unknown: whether other rust_decimal windows registered from 16-unit builds still fit at 12. Only the five targets
  here were checked.
