# Collector of 16-byte items filtered out of 0x510-byte records (0x2354670)

- Task: RE-010, issue #3919 (exchange orchestration). Component: exchange; dependencies: rust-alloc.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `59c757a48c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (454 bytes, 434 equal without masking) equals the function that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2354670` | 454 | main | `<alloc::vec::Vec<wide::Item> as SpecFromIterNested<wide::Item, FilterMap<slice::Iter<wide::Record>, _>>>::from_iter` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

0x2354670 (0x2354670..0x2354836, 454 bytes) is `Vec::from_iter` (`SpecFromIterNested`) over `filter_map` of a borrowed slice iterator. Its only direct caller is 0x2c37ee0 (call at 0x2c37f8e),
an exchange function that is not matched yet.

Observed in the node:

- The iterator arrives as two pointers (rsi = current, rdx = end); the closure has no captures.
- Input stride 0x510; the closure reads the word at +0x50 of a record and yields an item only when it is not zero, so the field is an `Option<NonZeroU64>` (or a type with the same niche).
- Output items are 16 bytes, alignment 8: a tag word and the read word. The tag is 0 for every pushed item, and 2 marks "no item", so the item is a two-variant enum with a word payload.
- First allocation of four items (`_rjem_malloc(0x40)`), failure through `handle_error(8, 0x40)` (0x141e264); growth through `do_reserve_and_handle` 0x231e050 with (additional 1, alignment 8, size 0x10);
  the landing pad frees the buffer with `_rjem_sdallocx(ptr, cap * 16, 0)` and resumes.

What decided the match: with one or several units out of three the length store of the first item (`mov qword [rsp+0x18],1`) is merged with the store of the loop into the loop head,
which gives 438 bytes (one 9-byte store and a 7-byte alignment pad fewer). With the unit layout of RE-001-node115-flat-row-collector (0x23788c0, another `from_iter` of the same std
module) the node's form appears: 3 units, weights and the `Glue`/`others`/`grow` users of the raw vector items. 1, 2 and 4 to 8 units give 438 bytes (1 unit inlines the collector).

Build devices, no claim about the node: 3 codegen units; weights (`Weight` for `vec::IntoIter`, one function in `wide`); `Glue`, a method on `Vec<Mark>` that uses the inline library items of
the raw vector's module; collectors of three other row layouts (`others`); growth of two other layouts (`grow`); `#[inline(never)]`.
The record type, its other fields, the second variant of `Item` and all names are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 1 equal body; 1 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`.)

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | different body: 127 bytes built, 142 in the node (the same binding as RE-001-node115-flat-row-collector) |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal body |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it; the caller 0x2c37ee0 stays unmatched.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-filter-collect-2354670/harness/Cargo.toml
python3 -B research/work-items/RE-010-i3919-exchange-filter-collect-2354670/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
