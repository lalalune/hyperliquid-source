# Collection of address and amount rows from a hybrid map (0x3d72aa0)

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f1295aee66`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (815 bytes, 784 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d72aa0` | 815 | main-u3 | `<alloc::vec::Vec<([u8; 20], u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], u64), core::iter::adapters::map::Map<address_amo` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

`0x3d72aa0` (815 bytes) is `map.iter().map(|(a, v)| (*a, *v)).collect::<Vec<_>>()` over a map that is either a ring of rows or a tree. Its only caller is `0x3bfaec0`.

Observed in the node code: the iterator is a tagged union (first word 2 = ring with two slices of 0x20-byte rows, otherwise a tree iterator whose remaining count is at +0x40); the first row is read before the allocation, which has room for at least four rows; each output row has 0x20 bytes, 20 key bytes at +0x00 and a word at +0x18; the tree step `0x37c4430` stays a call. The already matched relative `0x3d70a50` (RE-008-staking-owner-minima-3d70a50) reads 0x28-byte rows and is otherwise alike.

Inferred: that the 20 bytes are an address and the word is an amount; the names. `l1_map.rs` is a small model of the map type with only the borrowed iterator.

Build devices (not claims about the node): 3 codegen units, `addresses` (a second collector over the same iterator) and `Filler`, which only gives the unit of `Vec` weight. Without them the tree step is inlined and the function has 1,209 to 1,280 bytes. The set of parts was found with `hlm search`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 3 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-address-amount-rows/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-address-amount-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
