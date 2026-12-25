# Key collector of a hybrid map with 104-byte rows

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7c394db42e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,247 bytes, 1,212 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5b9d2b0` | 1,247 | main | `<alloc::vec::Vec<main_stub::Address> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<main_stub::Address, core::iter::adapters::copied::Copied` |

Builds: `main` is `harness/main_stub/Cargo.toml`, target `main_stub`, 8 units, flags `['--cfg=s_two', '--cfg=k_dropvec', '--cfg=k_grow', '--cfg=k_many', '--cfg=k_near', '--cfg=k_refs', '--cfg=k_rest', '--cfg=k_some', '--cfg=k_step', '--cfg=k_vals', '--cfg=k_vec', '--cfg=s_fn', '--cfg=s_pairs', '--cfg=s_ref']`.

0x5b9d2b0 collects the 20-byte keys of a hybrid map (a ring of rows below 32 entries, a `BTreeMap` above) into a vector.

Observed: ring rows of 0x68 bytes, 20-byte output rows with alignment 1, first allocation of four rows, the tree iterator called once
(0x51354a0) and inlined in the loop with the `navigate.rs` panic locations. Inferred: the names, and that the 80-byte value is plain data.
The value type is a stand-in; it never enters the code of this function.

The collector has to be spelled `.map(|(k, _)| k).copied()`; a map that copies the key itself gives another block order.

Build devices, no claim about the node: unit count, `#[inline(never)]`, a second module, and other users of the same map and vector
types (the cfg names in cases.json). Some of these users collect (key, first word) pairs, which is the shape of 0x5ba6950; that function
is not equal yet and not claimed here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 4 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-row80-key-collectors/harness/main_stub/Cargo.toml
python3 -B research/work-items/RE-001-node115-row80-key-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
