# Collect of 20-byte addresses from 72-byte rows into an ordered set

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `217cfb7f43`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (486 bytes, 451 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5346420` | 486 | main | `<alloc::collections::btree::set::BTreeSet<T> as core::iter::traits::collect::FromIterator<T>>::from_iter` |

Builds: `main` is `harness/Cargo.toml`, target `address_sets`, units as in its profile.

`0x5346420` is `BTreeSet<Address>::from_iter` for `rows.iter().map(|row| row.address)`: a slice of 72-byte rows with a 20-byte address at 0x28. It collects the
addresses into a vector of the exact size, sorts it (insertion sort up to 20 entries, the stable sort of core above) and builds the tree from the sorted
vector with `bulk_push`.

Observed: the row size (division of the length by 72), the offset, the address size, the thresholds and the call targets. Inferred: the names; the other bytes
of a row are fillers. The insertion sort `0x53e5830` is called with two arguments: it is local to the unit of its callers, so LLVM removed the constant offset
and the unused comparison closure. The collects of this family from `0x5345700` to `0x5348fa0` all call that copy.

Build devices: the code is in a library crate, because rustc exports the out-of-line stable sort of a library and the node calls it through the GOT; every
collect has two callers, so that it is not inlined; four codegen units; and three long methods that compute nothing (`w0`, `w1`, `w2`), which keep the units of
`alloc::vec`, of the ordered map and of the crate itself apart from the unit that holds the set collects and the insertion sort. The parts `c0` to `c8`, `d0`,
`d1` and `f0` to `f7` are off in this build. None of this says anything about the node's own source.

Not equal yet: `0x5347470`, the same collect for `set.iter().copied()`. With eight units and all parts `c0` to `c8` its only difference is that the build passes
the two removed arguments.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::slice::sort::stable::driftsort_main` | `0x36f6870` | core (rustc-1.95.0-sysroot) _ZN4core5slice4sort6stable14driftsort_main17h3b66627 (RE-002-node115-driftsort-fields) | different body: 318 bytes built, 326 in the node |
| `alloc::collections::btree::append::<impl alloc::collections::btree::node::NodeRef<alloc::c` | `0x4ca9730` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree6append178_$LT$impl$u20 (RE-002-node115-btree-bulk-link) | different body: 2119 bytes built, 1713 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-address-set-collects/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-address-set-collects/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
