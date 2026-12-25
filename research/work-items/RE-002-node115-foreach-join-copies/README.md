# Rayon joins of two parallel for_each loops, the copies beside in_worker

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2730dc4115`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (4,960 bytes, 4,557 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x59de630` | 1,205 | main-u5 | `rayon_core::join::join_context closure over IndexMap entries (24 bytes), for_each; helper of the left half inlined; first of two copies` |
| `0x59df940` | 1,275 | main-u4 | `rayon_core::join::join_context closure over mutable 0x510-byte rows, nested for_each; helper of the left half inlined; first of two copies` |
| `0x59dfe40` | 1,205 | main-u5 | `rayon_core::join::join_context closure over IndexMap entries (24 bytes), for_each; helper of the left half inlined; second of two copies` |
| `0x59e5c30` | 1,275 | main-u4 | `rayon_core::join::join_context closure over mutable 0x510-byte rows, nested for_each; helper of the left half inlined; second of two copies` |

Builds: `main-u5` is `harness/Cargo.toml`, 5 units; `main-u4` is `harness/Cargo.toml`, 4 units.

Four `join_context` closures of rayon-core 1.12.1 that `registry::in_worker` calls. Each queues the right half of a slice, runs the left half
itself and then waits for or takes back the queued job. In these copies the recursive bridge helper of the left half is inlined.

- 0x59de630 and 0x59dfe40 (1,205 bytes) belong to the helpers 0x5b3d390 and 0x5b375f0 (RE-002-node115-rayon-indexmap-helper), a `for_each`
  over the entries of an index map. The serial loop steps by 24 bytes and calls the closure shim (0x5943850 or 0x5943160) with the address of a
  stack copy of the two consumer words, entry + 8 and entry + 0x10, that is with a key and a value.
- 0x59df940 and 0x59e5c30 (1,275 bytes) belong to the helpers 0x5b3a780 and 0x5b3cc30 (RE-002-node115-rayon-nested-for-each-helper) and the
  drivers 0x5b34540 and 0x5b346d0. The loop steps by 0x510 bytes over mutable rows. For every row it takes the entry pointer at +0x68 and
  the length at +0x70 of an index map, stores the row address as the only captured reference and calls the bridge callback 0x3ddbc80, which
  starts the inner parallel loop.
- The two copies of a pair differ in their call targets only.

Inferred: all names and element types. The closure bodies are not modelled; they are fillers that are too long to be inlined.

What decided the match:

- Symbol names. A unit's functions are sorted by symbol name, and LLVM visits the functions of a call cycle (here `in_worker`, the join
  closure and the helper) in that order. With v0 names `in_worker` is inlined into the join closure as well (1,481 bytes instead of 1,275),
  with the default legacy names it stays a call. `verify.py` of this packet therefore has one more build option, `"names": "legacy"`, which
  leaves out `-Csymbol-mangling-version=v0`. The comparison itself is unchanged.
- Import depth. ThinLTO imports a callee only up to a size that shrinks with every call level. The loop over the 24-byte entries is inlined
  completely when the helper shares a unit with `rayon::iter::map`, `for_each` and the core iterator adapters, but not with `rayon::slice`
  (5 units and the filler `long_slice`). The nested loop stops at the callback, as in the node, when the inner loop comes from a second crate
  (`mark_keyed` in `base`, built with 2 units).
- Build devices: 4 and 5 units, 2 units for the crate `base`, the fillers `long_join` and `long_slice`, `long!` closure bodies, `#[inline(never)]`
  entry points. They say nothing about the node's own source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 33 referenced symbols: 27 equal body; 4 different body; 2 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `crossbeam_deque::deque::Worker<T>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `crossbeam_deque::deque::Worker<T>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `core::ops::function::impls::<impl core::ops::function::FnMut<A> for &F>::call_mut` | `0x5943160` | Crossed-book slot link validation (RE-006-i3915-crossed) | different body: 375 bytes built, 1772 in the node |
| `core::ops::function::impls::<impl core::ops::function::FnMut<A> for &F>::call_mut` | `0x5943850` | Crossed-book slot link validation (RE-006-i3915-crossed) | different body: 375 bytes built, 1772 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/slice/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-foreach-join-copies/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-foreach-join-copies/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
