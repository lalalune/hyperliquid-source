# rayon joins and bridge helpers of three parallel user collects

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (6,474 bytes, 5,989 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2952250` | 1,806 | joins | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<indexmap::Bucket<rayon_collect_joi` |
| `0x2952960` | 1,790 | joins | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<indexmap::Bucket<rayon_collect_joi` |
| `0x29f97e0` | 903 | helpers | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<(rayon_collect_joins::rows::User,` |
| `0x29fada0` | 997 | helpers | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<indexmap::Bucket<rayon_collect_joins::rows::User, rayon_collect_j` |
| `0x29fc240` | 978 | helpers | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<indexmap::Bucket<rayon_collect_joins::rows::User, rayon_collect_j` |

Builds: `joins` is `harness/Cargo.toml`, 3 units, flags `['--cfg=w0', '--cfg=w1']`; `helpers` is `harness/Cargo.toml`, 4 units, flags `['--cfg=d0', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d9', '--cfg=d10', '--cfg=d11', '--cfg=d12', '--cfg=d13', '--cfg=d14', '--cfg=d15', '--cfg=d16', '--cfg=d17', '--cfg=f1', '--cfg=f2', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=f7', '--cfg=w3', '--cfg=w4', '--cfg=w5', '--cfg=w6', '--cfg=w7']`.

The functions belong to three parallel collects over the entries of an `IndexMap` keyed by 20-byte users (96-byte buckets: hash at 0, value at 8, key at
0x48). rayon splits the slice of buckets, each half collects a `LinkedList<Vec<Row>>`, and the lists are joined.

| Collect | Row | Bridge helper | Join closure | `collect_extended` |
| --- | --- | --- | --- | --- |
| fee changes per user | user and a vector of 152-byte items, 48 bytes | `0x29fada0` | `0x2952250` | `0x231f240` (registered by others) |
| dex holdings per user | user and a vector of 16-byte items, 48 bytes | `0x29fc240` | `0x2952960` | `0x231eb90` (registered by others) |
| users that are due | user, 20 bytes | `0x29f97e0` | `0x29587b0` (registered before) | |

The two join closures differ from `0x29587b0` (RE-002-i3914-due-users-join) only by the drop of the rows: a loop over the 48-byte rows that frees the inner
vector (`imul rsi, rax, 0x98` and `shl rsi, 4`).

What decides the shape of a join closure is where the called library code is compiled. The node inlines `WorkerThread::take_local_job` but calls
`Worker::pop`, `Stealer::steal` and `LinkedList::drop`. The harness gets this when `crossbeam_deque` and `alloc::collections::linked_list` have codegen
units of their own. rustc puts a method into the unit of its self type and merges the smallest units first, so `weight.rs` gives a long method that computes
nothing to `crossbeam_deque::Worker<u8>` and to `LinkedList<u8>` (parts `w0` and `w1`, build `joins`). This worked at the first try, with three units.

Observed: bytes, row sizes, offsets, call targets, and the panic locations (rayon 1.10.0, rayon-core 1.12.1, crossbeam-deque 0.8.5 have the node's lines and
columns). Inferred: what the collects are for (from the registered callees and callers) and all names. The closures passed to `filter_map` are stand-ins: the
functions here only pass a reference to them.

Build devices: the unit counts, the weights, the filler functions `f0` to `f7`, and the optional users `d0` to `d17` of the list and vector code. The set of
the build `helpers` was found by `hlm search` and is not minimal. None of this says anything about the node's own source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 45 referenced symbols: 32 equal body; 10 different body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<index` | `0x29fada0` | rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProd (RE-002-node115-rayon-collect-joins) | different body: 693 bytes built, 997 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<index` | `0x29fc240` | rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProd (RE-002-node115-rayon-collect-joins) | different body: 693 bytes built, 978 in the node |
| `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(rayon_collec` | `0x24e61b0` | ReassessFees Rayon folder consume_iter (RE-010-node115-reassess-fold) | different body: 463 bytes built, 520 in the node |
| `<rayon::iter::filter_map::FilterMapFolder<rayon::iter::extend::ListVecFolder<(rayon_collec` | `0x24e57b0` | bound to symbol /^_RINvYINtNtNtCs[0-9A-Za-z]+_5rayon4iter10filter_map15FilterMap (RE-002-node115-rayon-collect-joins) | different body: 534 bytes built, 552 in the node |
| `<rayon::iter::filter::FilterFolder<rayon::iter::extend::ListVecFolder<(rayon_collect_joins` | `0x24e5f90` | bound to symbol /^_RINvYINtNtNtCs[0-9A-Za-z]+_5rayon4iter6filter12FilterFolderIN (RE-002-node115-rayon-collect-joins) | different body: 347 bytes built, 543 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2952250` | rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer (RE-002-node115-rayon-collect-joins) | different body: 1758 bytes built, 1806 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2952960` | rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer (RE-002-node115-rayon-collect-joins) | different body: 1726 bytes built, 1790 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x29587b0` | rayon-core 1.12.1 join_context closure for the due-user collect (RE-002-i3914-due-users-join) | different body: 1602 bytes built, 1666 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x2d0ecc0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17hde8 (RE-002-node115-rust-tls-runtime-census) | different body: 1173 bytes built, 547 in the node |
| `<crossbeam_deque::deque::Stealer<rayon_core::job::JobRef>>::steal` | `0x2d0eef0` | crossbeam-deque (0.8.5,0.8.6,0.8.8) _ZN15crossbeam_deque5deque16Stealer$LT$T$GT$ (RE-002-node115-rust-tls-runtime-census) | different body: 480 bytes built, 482 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/plumbing/mod.rs`, `rayon/src/slice/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-collect-joins/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-collect-joins/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
