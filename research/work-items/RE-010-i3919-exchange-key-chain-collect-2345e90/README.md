# Collector of keyed rows chained with one optional element (0x2345e90)

- Task: RE-010, issue #3919 (exchange orchestration). Component: exchange; dependencies: rust-alloc.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7cafa127e9`.
- Claim status: observation for bytes, unwind data and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (701 bytes, 658 equal without masking) equals the function that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts and weight functions are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2345e90` | 701 | main | `<Vec<wide::Elem> as SpecFromIterNested<_, Chain<Map<vec::IntoIter<(u64, String)>, _>, option::IntoIter<wide::Elem>>>>::from_iter` (TrustedLen) |

Builds: `main` is `harness/Cargo.toml`, 6 units.

0x2345e90 (0x2345e90..0x234614d) is the collector that drives `Chain::fold` 0x2b7f3a0, which is already matched in
[RE-010-node115-key-string-chain-fold](../RE-010-node115-key-string-chain-fold/README.md). That packet left this collector unmatched:
"register allocation and branch layout differ". Its only direct caller is 0x2c5be90 (3,658 B, an exchange lead that is not matched yet).

Observed in the node:

- The iterator arrives by reference. The first half is a `vec::IntoIter` of 32-byte rows (buffer at +0x28, cursor +0x30, end +0x40). The
  second half is an `Option<Elem>` whose niche is the word at +0x10, the element's `String` capacity. A signed compare with
  0x8000000000000001 (`setg`) counts it as one element unless the word is 0x8000000000000000 (`None`) or 0x8000000000000001 (half gone).
- The capacity is the exact `TrustedLen` bound: `(end - cursor) / 32` plus one for a present last element. Elements are 40 bytes. A length
  above 0x333333333333333 goes to `handle_error(0, ...)` (0x141e264), and an allocation failure to `handle_error(8, size)`.
- `Chain::fold` 0x2b7f3a0 writes the elements through the `extend_trusted` guard. `do_reserve_and_handle` 0x231e050 is the growth path
  for a lower bound below the upper one. The pads call the `Chain` destructor 0x230c2b0 and the `Vec` destructor 0x22ff290.

What decided the match: the source of the chain-fold packet with the unit layout of
[RE-010-i3919-exchange-pair-collect-23516a0](../RE-010-i3919-exchange-pair-collect-23516a0/README.md). That layout merges `alloc::raw_vec`
into the unit of `alloc::vec` while the iterator units stay apart (6 units, `pump.rs`). At 3, 4, 5, 7, 8 and 16 units the collector is
496 bytes or is inlined.

Build devices, no claim about the node: 6 codegen units; weights (`Weight` for `vec::IntoIter`, one function in `wide`); `Glue`, `others`
and `grow` from [RE-010-i3919-exchange-filter-collect-2354670](../RE-010-i3919-exchange-filter-collect-2354670/README.md); `pump.rs`;
`#[inline(never)]`. `Elem` is `repr(C)` so that the `String` stays last, as in the chain-fold packet. The zero word at +8 and all names are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body; 1 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`.)

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<Chain<Map<vec::IntoIter<(u64, String)>, _>, option::IntoIter<Elem>> as Iterator>::fold` | `0x2b7f3a0` | equal body |
| `drop_in_place::<Chain<..>>` | `0x230c2b0` | equal body |
| `drop_in_place::<Vec<wide::Elem>>` | `0x22ff290` | equal body |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal body |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | different body: 127 bytes built, 142 in the node (the same binding as RE-010-i3919-exchange-filter-collect-2354670) |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | allocator, through the GOT |
| `_Unwind_Resume` | `0x63f0a50` | PLT |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it; the caller 0x2c5be90 stays unmatched. Its siblings
  0x55d46f0 and 0x55d5540 do not call 0x2345e90. Whether one of their callees is the same collector in another unit is not checked here.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-key-chain-collect-2345e90/harness/Cargo.toml
python3 -B research/work-items/RE-010-i3919-exchange-key-chain-collect-2345e90/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
