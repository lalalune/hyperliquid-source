# Clone of the order iterator, `<vec::IntoIter<Order> as Clone>::clone` (0x27881a0, 0x5968b60)

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f43606d37f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (918 bytes, 893 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x27881a0` | 476 | main | `alloc (rustc 1.95.0) <vec::IntoIter<T> as Clone>::clone, T = 0x48-byte order, with the capacity check (stand-in type argument) (0x27881a0)` |
| `0x5968b60` | 442 | users | `alloc (rustc 1.95.0) <vec::IntoIter<T> as Clone>::clone, T = 0x48-byte order, without a capacity check (stand-in type argument) (0x5968b60)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile; `users` is `harness/Cargo.toml`, 2 units, flags `['--cfg=more_users']`.

Both functions are the clone of `alloc::vec::IntoIter` for the 0x48-byte order of an action. The remaining slice is copied into a new allocation of `len * 0x48` bytes, element by element.

**Observed in the node.** For each element: the byte at +0x19 is the tag of the order type; only for tag 2 the six bytes at +0x1a are copied. The byte at +0x32 is the tag of the client id; its 16 bytes at +0x33 are copied only for tag 1. The byte at +0x30
is loaded before the pair at +0x20 and +0x28. 0x27881a0 has a capacity check in front of the allocation, 0x5968b60 has none.

**What decided the match.** The order type is the one of RE-006-node115-order-modify-events: generic over the asset, with quantities that carry a unit marker. For a plain struct rustc folds the clone of an optional 16-byte id into one 17-byte copy. The side is
declared before price and asset, which gives the order of the loads. The same clone, with the same two tests, occurs inline in the spot order placement (0x5af0760, +0x25b..+0x29f).

**Builds.** `main` (16 codegen units) gives 0x27881a0. `users` (2 units, `--cfg more_users`: two more functions that clone vectors and iterators of orders) gives 0x5968b60. The extra users and the unit count are a build device found by search;
they say nothing about the callers in the node (0x2c28f20 for the first, 0x5561980 and 0x55650b0 for the second).

**Inferred:** the names, and that the element is the order of an action. The type argument is a stand-in with the observed layout and clone.

This replaces the unequal row of RE-005-node115-intoiter72-clone for 0x27881a0. That row had the component action-dispatch; the function is generic library code, so it is now foundation with the dependency rust-alloc.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 2 not compiled by this harness; 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-order-into-iter-clone/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-order-into-iter-clone/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
