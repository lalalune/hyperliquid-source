# Flat-map collector of 16-byte items over 0x510-byte records (0x23616f0, 0x22b4d20)

- Task: RE-010, issue #3919 (exchange orchestration). Component: exchange; dependencies: rust-alloc (0x23616f0), rust-core (0x22b4d20).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `0e4473efcd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,169 bytes, 1,101 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x23616f0` | 771 | main | `<Vec<wide::Item> as SpecFromIterNested<wide::Item, FlatMap<slice::Iter<wide::Record>, Vec<wide::Item>, _>>>::from_iter` |
| `0x22b4d20` | 398 | main | `<FlatMap<slice::Iter<wide::Record>, Vec<wide::Item>, _> as Iterator>::next` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

0x23616f0 (0x23616f0..0x23619f3) is `Vec::from_iter` over a `flat_map` that it receives by pointer (0x58 bytes: front and back `vec::IntoIter<Item>`, the fused slice iterator, one captured
pointer). It calls 0x22b4d20, the flat map's `next`, for the first item (0x2361707) and in the loop (0x23618a8); 0x22b4d20 has no other direct caller. The only direct caller of 0x23616f0 is 0x2c37ee0 (call at 0x2c38111), which also calls 0x2354670; it is not matched yet.

Observed in the node:

- Input stride 0x510; the record word at +0x50 is the link of RE-010-i3919-exchange-filter-collect-2354670 (same record layout, same 16-byte item with tag 0 and the link as payload, 2 = no item).
- The closure captures one pointer and reads a byte through it. 0 and 1 give an empty vector; 3 and 4 give a vector of one item; 2 gives one item when the link is not zero.
  So the byte is an enum of five values (inferred), and the closure reads the link before it looks at the byte (the load comes before the test of 3 and 4 in both loops).
- Inner vectors: one allocation of 0x10 bytes (`_rjem_malloc`), failure through `handle_alloc_error(8, 0x10)` (0x141e251), so the vector is made by `vec![item]`; empty vectors allocate nothing.
- The collector: initial capacity `max(4, lower + 1)` from the two inner size hints, failure through `handle_error` 0x141e264; growth through 0x231e050 with the size hint as the extra count; drop glue of the
  flat map 0x2308610 on unwinding (equal body here; registered in another window).

What decided the match:

- 0x23616f0 needs the unit layout of RE-001-node115-flat-row-collector at 3 units (as 0x2354670); at 4 to 16 units it is 740 bytes.
- 0x22b4d20: a closure body with the match in line gives 430 bytes. The match gets the link already read and lives in a function of another module (`far::items(r.link, mode)`).
  If the function reads the record itself, the load moves into the match arms and the two arms allocate separately (461 bytes). If it is inlined before the link, a dead store
  of the vector pointer stays on the first-item path and the allocation is not shared (430 bytes).

Build devices, no claim about the node: 3 codegen units; weights (`Weight` for `vec::IntoIter`, one function in `wide`); `Glue`, a method on `Vec<Mark>` that uses the inline library items of
the raw vector's module; collectors of three other row layouts (`others`); growth of two other layouts (`grow`); the module `far`; `#[inline(never)]`.
The record type, its other fields, the second variant of `Item`, the names of the five modes and all other names are stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body (0x22b4d20, 0x2308610, 0x141e251, 0x141e264); 1 different body (0x231e050: 127 bytes built, 142 in the node, the same binding as RE-001-node115-flat-row-collector);
2 not compiled by this harness (`_rjem_malloc`, `_rjem_sdallocx`); 1 static or table (`_Unwind_Resume`). The basis is stated per symbol in `records.json`, `referents`.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it; the caller 0x2c37ee0 stays unmatched.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-flat-collect-23616f0/harness/Cargo.toml
python3 -B research/work-items/RE-010-i3919-exchange-flat-collect-23616f0/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
