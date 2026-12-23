# vectors collected from two ring layouts and from borrowed tree rows

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7fc0ea872e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (1,941 bytes, 1,874 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x236bbf0` | 545 | main | `<alloc::vec::Vec<(u64, f64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, f64), alloc::collections::vec_deque::into_iter::IntoIter<(` |
| `0x2374d40` | 628 | main | `<alloc::vec::Vec<([u8; 32], ())> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 32], ()), alloc::collections::vec_deque::into_iter::In` |
| `0x5b772f0` | 768 | main-u6 | `<alloc::vec::Vec<(&[u8; 20], &[u64; 10])> as alloc::vec::spec_from_iter::SpecFromIter<(&[u8; 20], &[u64; 10]), alloc::collections::btree::map::Iter<[u` |

Builds: `main` is `harness/Cargo.toml`, target `o`, 2 units; `main-u6` is `harness/Cargo.toml`, target `o`, 6 units.

All three functions are `Vec::from_iter` bodies of the Rust library over iterators whose length is known, so the vector is allocated once at its exact size.

What the node code shows:

- `0x236bbf0` moves 16-byte rows out of a `VecDeque`: the word at +0 through an integer register and the word at +8 with `movsd`, so the
  second field is a floating-point value. Its two callers, `0x23b8320` and `0x23b9ba0`, are registered as `BTreeMap::from_iter`.
- `0x2374d40` moves 32-byte rows with two 16-byte copies out of a `VecDeque`. Its two callers, `0x23b5550` and `0x23b6620`, are registered as
  `BTreeMap::from_iter`, so the row is taken to be a 32-byte key without a value (a set).
- `0x5b772f0` walks a `BTreeMap` by reference and writes pairs of pointers (16-byte slots): key at node +0x378 with stride 20, value at
  node +0 with stride 80, parent index at +0x454, length at +0x456, edges from +0x458. Its caller `0x51f57d0` is registered as a rayon shared iterator
  over a `BTreeMap`; rayon collects the rows of a borrowed tree into such a vector. `0x5b790b0` (packet RE-009-abci-begin-pairs) is the same
  body for an 88-byte value.

Inferred: all type and function names. The value words are layout stand-ins.

Build devices: the harness of packet RE-002-node115-ring-row-collectors, with four more row types. 31 row types are instantiated next to 48 plain integer
functions, so that the callers form one unit and the library code the others; every collector has two callers, so that it stays a function;
`other_tree` and `other_words` are second users of the shared reserve helper. The two ring collectors are equal at 2 units, the borrowed
rows at 6 units (in the 2-unit build the tree step is optimised differently: 749 bytes).

Still open: `0x234bec0` (786 bytes), the borrowed rows with an 88-byte value called from `0x2425870` and `0x2425d20`. The 6-unit build has the same
instructions (784 bytes) with other registers: the node keeps the first argument and later the buffer pointer in one register.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 2 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-ring-row-collectors-b/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-ring-row-collectors-b/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
