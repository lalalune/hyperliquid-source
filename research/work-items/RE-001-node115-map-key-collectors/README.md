# Keys of a ring-or-tree map with 112-byte rows collected into a vector (0x5b93830)

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2418cc5a1d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,279 bytes, 1,244 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5b93830` | 1,279 | main | `<alloc::vec::Vec<l1::Address> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<l1::Address, core::iter::adapters::copied::Copied<core::iter::a` |

Builds: `main` is `harness/main_stub/Cargo.toml`, target `main_stub`, 4 units, flags `['--cfg=k_box', '--cfg=k_copy', '--cfg=k_near', '--cfg=k_next3', '--cfg=k_set2']`.

`0x5b93830` (1,279 bytes) is `Vec<[u8; 20]>::from_iter` of rustc 1.95.0's standard library over `map.keys().copied()`. It is called from the two copies of the book's user snapshot, `0x58f8450` and `0x58f8620`.

Observed in the node:

- The iterator's first word is 2 for the ring (two slices with 112-byte rows, the second one entered when the first is used up) and 0 or 1 for a tree iterator with its remaining length at +0x40.
- The edges of a tree node start at +0x4b0 and the keys at +0x3d0, which fits eleven 88-byte values and eleven 20-byte keys.
- The first capacity is the larger of 4 and the remaining length plus one; rows of the output have 20 bytes and alignment 1.

Inferred: the value is modelled as `[u64; 11]`; it does not enter these bytes. `0x234ce70` (RE-009-node115-abci-signer-lists) is the same iterator collected on the way to a `BTreeSet`; the harness is that packet's, with other users.

Build devices: 4 codegen units; the users selected by the five cfg names in cases.json. Decisive were the caller of the collector in a module of its own (the function is then visible outside its unit and returns the result pointer in `rax`) and a zero-sized `Box::new(())` in the unit (it moves the allocation failure block to the end). The rest only steers inlining and says nothing about the node's callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 4 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-map-key-collectors/harness/main_stub/Cargo.toml
python3 -B research/work-items/RE-001-node115-map-key-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
