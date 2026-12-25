# Gated EVM balance queries for one and two items, copies 0x29a9e60 and 0x29aa110

- Component: evm; dependencies: none. Issues: ['#3918', '#3929'].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `65dd58878d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,721 bytes, 1,637 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x29a9e60` | 680 | main | `node115_evm_query_pair::query::gated::<1>` |
| `0x29aa110` | 1,041 | main | `node115_evm_query_pair::query::gated_two` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

**What the functions do.** `fn(out, context, mode: u8, owner: [u8; 20], items: [[u8; 20]; N]) -> Option<[[u64; 4]; N]>` with N = 1 (0x29a9e60) and N = 2
(0x29aa110). Both have one caller, 0x2c70160. They are the second copies of 0x5480650 and 0x5480200 (RE-011-node115-evm-queries-and-readers, where the
source comes from) and follow the same steps: the owner must be a fixed address for modes 2 and 3 (modes 0 and 1 compare it with itself), 0x29a1290 reads the
target address, that one must be a second fixed address for modes 2 and 3, then 0x29620e0 projects each item with four references (target, context, owner,
mode), and the results are collected through `Option<Vec<_>>` into an array. Every failure gives `None`.

Observed: constants, mode tests, order of the captures, call targets, sizes. Inferred: all names and the meaning of the projection as a balance read
(from the packet above).

**What differs from 0x5480650 and 0x5480200.** The items are passed on in place (`rdx` = item + 0, + 0x14) instead of through a copy, and the result of the
one-item projection is written straight into the array: here LLVM knew that the callee only reads its argument. The stand-ins `target` and `balance` are therefore
real functions with bodies, not external declarations. The one-item function is the generic itself, the two-item function is a wrapper that inlined it;
with a wrapper for one item too, a store of `None` is duplicated (687 instead of 680 bytes).

Not covered: the collector 0x23759e0 (516 bytes), which the two-item query calls. The harness compiles the 479-byte body of its twin 0x5b883e0 instead. It is matched in
[RE-011-node115-evm-query-collector](../RE-011-node115-evm-query-collector/README.md).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 5 referenced symbols: 3 different body; 1 equal body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_evm_query_pair::query::target` | `0x29a1290` | nothing | different body: 76 bytes built, 19770 in the node |
| `node115_evm_query_pair::query::balance` | `0x29620e0` | exact copy of node115-evm-checked-balance-5ace330; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 163 bytes built, 984 in the node |
| `<alloc::vec::Vec<[u64; 4]> as alloc::vec::spec_from_iter::SpecFromIter<[u64; 4], core::ite` | `0x23759e0` | nothing | different body: 479 bytes built, 516 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-query-pair/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-query-pair/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
