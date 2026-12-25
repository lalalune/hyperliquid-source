# RE-002 #11390 #3929: functions of node #115 from the sysroot-residual-census harness at other codegen-unit counts

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9abb776e50`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (2,779 bytes, 2,633 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2321f50` | 353 | hl_v1_bin-u2 | `<alloc::vec::Vec<T,A> as core::clone::Clone>::clone` |
| `0x58473f0` | 1,213 | hl_dql_bin-u10 | `<alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone` |
| `0x584c4c0` | 1,213 | hl_dql_bin-u10 | `<alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone` |

Builds: `hl_dql_bin-u10` is [RE-002-node115-sysroot-residual-census](../RE-002-node115-sysroot-residual-census/) `harnesses/rsc5_dequemap_l/Cargo.toml`, target `hl_dql_bin`, its own crates at 10 units; `hl_v1_bin-u2` is [RE-002-node115-sysroot-residual-census](../RE-002-node115-sysroot-residual-census/) `harnesses/rsc5_nearfix_rv1/Cargo.toml`, target `hl_v1_bin`, its own crates at 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 7 equal body; 3 different body; 2 import; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ops::function::impls::<impl core::ops::function::FnMut<A> for &mut F>::call_mut` | `0x561ad60` | nothing | different body: 1372 bytes built, 2018 in the node |
| `core::iter::traits::iterator::Iterator::try_fold` | `0x50f2fd0` | nothing | different body: 1936 bytes built, 2370 in the node |
| `<alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone` | `0x24f1e20` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-hashbrown-residual-containers-link) | different body: 1039 bytes built, 1353 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc5_dequemap_l/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_rv1/Cargo.toml
python3 -B research/work-items/RE-002-node115-sysroot-residual-census-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
