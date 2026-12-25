# Rayon bridge helper over borrowed (user, orders) pairs, two copies (0x29fa380, 0x29fbe00)

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b2975835b2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,158 bytes, 2,034 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x29fa380` | 1,079 | main | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&user_state::User, &rayon_ref_filters::rows::Orders)>, rayon::ite` |
| `0x29fbe00` | 1,079 | main | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&user_state::User, &rayon_ref_filters::rows::Orders)>, rayon::ite` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

`rayon::iter::plumbing::bridge_producer_consumer::helper` over `rayon::vec::DrainProducer<(&User, &Orders)>` with a `filter_map` folder on
`ListVecFolder<User>`: the first step of `refs.into_par_iter().filter_map(..).collect::<BTreeSet<User>>()` and of `par_extend` on such a set. The two node bodies are equal.

Observed in the node code: 16-byte items of two references; an item is kept if the words at +0x38 and +0x50 of the second reference are both zero (two empty maps);
the 20-byte value behind the first reference is copied into a list, which grows through the shared `RawVec::grow_one`; the finished folder is passed to
0x229b890 as it lies in the frame, with the reference to the filter closure still stored behind the list at `[rsp+0x20]`.

Inferred: the names `User` and `Orders`, that the two words are map lengths, and the outer collects (the node's callers are not rebuilt here).

**What decided the match.** `FilterMapFolder::complete` makes a 24-byte temporary of its inner folder. LLVM removes it, and so keeps the stored closure reference,
only if it knows that `ListVecFolder::complete` just reads its argument. It knows that if the `Drop` code of `Vec<User>` and `RawVec<User>` lies in the
same codegen unit as `ListVecFolder::complete`, and `filter_map` lies in another unit than the helper. This fits the node: 0x229b890 stands between code of `alloc::vec` and `alloc::raw_vec`.

**Build devices, not claims about the node.** `src/glue.rs` steers the partition into three units: helper, `rayon::vec`, job and registry; `filter_map` and the closures;
`rayon::iter::extend`, `alloc::vec` and `alloc::raw_vec`. It holds fillers that compile to nothing and extra users (`Long`, `Prod`, `Plumb`). `User` lies in a crate of its own
with one user of `push`, because the node calls a shared `grow_one` through the global offset table.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 13 referenced symbols: 8 equal body; 3 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2951590` | rayon_core::join::join_context closure over drained (key, account) references, e (RE-002-node115-chain-joins-shared-unit) | different body: 1570 bytes built, 1618 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2955920` | rayon_core::join::join_context closure over drained (key, account) references, e (RE-001-i3906-foundation-relocations-wave6) | different body: 1570 bytes built, 1618 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc600` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17ha (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rayon/src/vec.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-ref-filters/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-ref-filters/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
