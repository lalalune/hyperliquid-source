# rayon collects of 80-byte rows over registered users: joins, helpers and folder

- Component: foundation; dependencies: vendored-crates. Issues: ['#11389', '#3929'].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `53ed4e4275`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (6,208 bytes, 5,739 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x24e59e0` | 790 | fold | `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(user_state::User, user_state::View)>, rayon_user_rows::user_rows::rows_a` |
| `0x24e63c0` | 790 | fold | `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(user_state::User, user_state::View)>, rayon_user_rows::user_rows::rows_b` |
| `0x2956450` | 1,521 | joins | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<indexmap::Bucket<user_state::User,` |
| `0x2959330` | 1,521 | joins | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<indexmap::Bucket<user_state::User,` |
| `0x29fa060` | 793 | helpers | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<indexmap::Bucket<user_state::User, rayon_user_rows::rows::UserSta` |
| `0x29fb190` | 793 | helpers | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<indexmap::Bucket<user_state::User, rayon_user_rows::rows::UserSta` |

Builds: `joins` is `harness/Cargo.toml`, 4 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d3', '--cfg=d5', '--cfg=d6', '--cfg=d8', '--cfg=d9', '--cfg=d11', '--cfg=d12', '--cfg=d15', '--cfg=d16', '--cfg=f0', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=heavy', '--cfg=w0', '--cfg=w1', '--cfg=w2', '--cfg=w3', '--cfg=w5', '--cfg=w6', '--cfg=w7']`; `fold` is `harness/Cargo.toml`, 12 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d3', '--cfg=d6', '--cfg=d7', '--cfg=d9', '--cfg=d10', '--cfg=d11', '--cfg=d12', '--cfg=d13', '--cfg=d15', '--cfg=d16', '--cfg=f0', '--cfg=f1', '--cfg=f2', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=f7', '--cfg=g0', '--cfg=g1', '--cfg=g2', '--cfg=heavy', '--cfg=w0', '--cfg=w1', '--cfg=w3', '--cfg=w4', '--cfg=w7']`; `helpers` is `harness/Cargo.toml`, 5 units, flags `['--cfg=d0', '--cfg=d3', '--cfg=d7', '--cfg=d8', '--cfg=d11', '--cfg=d12', '--cfg=d15', '--cfg=d16', '--cfg=d17', '--cfg=f0', '--cfg=f1', '--cfg=f2', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=f7', '--cfg=g1', '--cfg=g2', '--cfg=w2', '--cfg=w6', '--cfg=w7']`.

**What the node does here.** Two parallel collects (0x231e880 and 0x231ef30 take the lists) walk the 96-byte buckets of one `IndexMap<[u8; 20], _>`
(key at +0x48) and keep the users that are in a map of the state. The two collects read states of different layout, the rest is the same source. Every collect has its own copy of three bodies, so there are three pairs: the
join closures 0x2956450 and 0x2959330, the bridge helpers 0x29fa060 and 0x29fb190, and the folders 0x24e59e0 and 0x24e63c0.

**The folder.** For each bucket it reads the state through two references, looks the user up in the hybrid map at state +0x1440 (+0x8d0 in the second folder; first word i64::MIN: a B-tree
with 80-byte values; otherwise a sorted ring searched through 0x24c7950), and skips users that are missing. For the others it calls
0x2f10640(out, state +0x1348 or +0x7d8, user, state +0x90, false), skips `None` (tag i64::MIN+2 at +0) and pushes an 80-byte row: the 20-byte user and the
56-byte value at +0x18. The value owns heap data (drop 0x2312e20): two variants without data (tags i64::MIN and i64::MIN+1) and one with a string, a vector of
88-byte parts and a word.

**The helpers.** `bridge_producer_consumer::helper` over `IterProducer<Bucket<_, _>>`; the lists of the halves are joined in place and the empty
rest is dropped through 0x2e4bdc0. The three-way test of `in_worker` (own registry, no worker, other registry) is inlined.

Observed: offsets, strides, sizes, tags, call targets. Inferred: the names, the variant names and the meaning of the map.

**Build devices, not claims about the node.** `user_rows.rs` holds six spellings of the same filter (`rows_a` to `rows_f`), of which some compile to equal code.
Only the split into codegen units decides the rest: `w*`, `f*`, `d*` are weights, fillers and extra users as in RE-002-node115-rayon-collect-joins, where most
of the harness comes from. New is `glue.rs`: a long `#[inline]` filler that compiles to nothing, called from `rayon::iter::FilterMap` and from `rayon::iter::extend`.
rustc merges the small units that share the most inlined items, so both modules end in one unit, away from `rayon::iter::plumbing`. The helper then calls
the `complete` of its folder with the whole folder in memory (0x229b990), as in the node. The stand-ins `view` and `views` exist to be called from another crate.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 43 referenced symbols: 24 equal body; 15 different body; 2 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<rayon::iter::extend::ListVecFolder<(user_state::User, user_stat` | `0x24abe30` | log4rs relocation-qualified match: _ZN4core3ptr82drop_in_place$LT$alloc..vec..Ve (RE-001-i3906-foundation-relocations-wave5) | different body: 94 bytes built, 100 in the node |
| `core::ptr::drop_in_place::<rayon::iter::extend::ListVecFolder<(user_state::User, user_stat` | `0x22ff4c0` | log4rs relocation-qualified match: _ZN4core3ptr82drop_in_place$LT$alloc..vec..Ve (RE-001-i3906-foundation-relocations-wave5) | different body: 94 bytes built, 100 in the node |
| `core::ptr::drop_in_place::<alloc::collections::linked_list::LinkedList<alloc::vec::Vec<(us` | `0x2e4bdc0` | LinkedList cleanup: 80-byte element vectors (RE-011-i3921-info-api-relocations-wave3) | different body: 222 bytes built, 227 in the node |
| `core::ptr::drop_in_place::<(user_state::User, user_state::View)>` | `0x2312e20` | core drop_in_place, snapshot row layout, 24-byte prefix (RE-001-node115-snapshot-row-drops) | different body: 268 bytes built, 252 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<index` | `0x29fa060` | rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProd (RE-002-node115-rayon-user-rows) | different body: 604 bytes built, 793 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<index` | `0x29fb190` | rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProd (RE-002-node115-rayon-user-rows) | different body: 604 bytes built, 793 in the node |
| `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(user_state::` | `0x24e59e0` | <rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(us (RE-002-node115-rayon-user-rows) | different body: 797 bytes built, 790 in the node |
| `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(user_state::` | `0x24e63c0` | <rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(us (RE-002-node115-rayon-user-rows) | different body: 797 bytes built, 790 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2956450` | rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer (RE-002-node115-rayon-user-rows) | different body: 1421 bytes built, 1521 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2959330` | rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer (RE-002-node115-rayon-user-rows) | different body: 1421 bytes built, 1521 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x2d0ecc0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17hde8 (RE-002-node115-rust-tls-runtime-census) | different body: 826 bytes built, 547 in the node |
| `<rayon::iter::extend::ListVecFolder<(user_state::User, user_state::View)> as rayon::iter::` | `0x229b990` | Rayon ListVecFolder::complete, 80-byte layout at (RE-002-rayon-list-complete) | different body: 297 bytes built, 250 in the node |
| `rayon_core::registry::WorkerThread::wait_until_cold` | `0x5bbbb60` | rayon-core (1.13.0) _ZN10rayon_core8registry12WorkerThread15wait_until_cold17he4 (RE-002-node115-rayon-link) | different body: 996 bytes built, 985 in the node |
| `user_state::view` | `0x2f10640` | bound to symbol /^_ZN10user_state4view17h[0-9a-f]{16}E(\.llvm\.\d+)?$/ (RE-002-node115-rayon-user-rows) | different body: 80 bytes built, 1127 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x5963030` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h9 (RE-002-node115-vecdeque-growth-link) | different body: 38 bytes built, 100 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/plumbing/mod.rs`, `rayon/src/slice/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-user-rows/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-user-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
