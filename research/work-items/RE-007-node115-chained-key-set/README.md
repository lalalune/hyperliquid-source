# Keys of two maps collected into a vector (0x3dc77c0)

- Component: foundation; dependencies: rust-alloc. Issues: #3916, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f42ee2dbad`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (743 bytes, 704 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3dc77c0` | 743 | main-u8 | `<alloc::vec::Vec<u64> as alloc::vec::spec_from_iter::SpecFromIter<u64, core::iter::adapters::copied::Copied<core::iter::adapters::chain::Chain<core::i` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

One function, 743 bytes: `Vec<u64>::from_iter` over `a.keys().chain(b.keys()).copied()`, where `a` and `b` are maps that keep few rows in a ring and many in a tree.
Its only caller 0x451e590 is the matching `BTreeSet<u64>::from_iter`, so the node collects the keys of two maps into a set.

Observed in the bytes: the 0x90-byte iterator (two halves of 0x48 bytes, tag 3 = half used up, tag 2 = ring form) is stepped once, the first capacity is the lower size hint plus one and at least 4,
then the iterator is copied to the stack and stepped until it ends. Ring rows are 72 bytes (the size hint divides by 9 after a shift by 3). The step 0x3d3af50 and the size hint 0x3d3b230
stay calls; the second use of the size hint, before the vector grows, is inlined. Inferred: the names, and the value type `[u64; 8]`: only its size is visible.

Build devices: 8 codegen units; `all_keys` and `hint_keys` are `#[inline(never)]`; `hint_keys` is a second user of the size hint, without it the size hint is inlined in both places.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 4 equal body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-chained-key-set/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-chained-key-set/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
