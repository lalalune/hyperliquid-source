# RE-002 #11389 #3929: rayon chain joins over the two slices of a deque

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9118785373`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,202 bytes, 2,902 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2e41cf0` | 351 | main-u2 | `<rayon::iter::chain::Chain<rayon::slice::Iter<([u8; 20], node115_rayon_deque_chain::Account)>, rayon::slice::Iter<([u8; 20], node115_rayon_deque_chain` |
| `0x2e41e50` | 351 | main-u2 | `<rayon::iter::chain::Chain<rayon::slice::Iter<([u8; 20], node115_rayon_deque_chain::Account)>, rayon::slice::Iter<([u8; 20], node115_rayon_deque_chain` |
| `0x5448fe0` | 1,250 | main-u2 | `rayon_core::join::join_context::<rayon_core::join::join::call<alloc::collections::linked_list::LinkedList<alloc::vec::Vec<[u8; 20]>>, <rayon::iter::ch` |
| `0x5449990` | 1,250 | main-u2 | `rayon_core::join::join_context::<rayon_core::join::join::call<alloc::collections::linked_list::LinkedList<alloc::vec::Vec<[u8; 20]>>, <rayon::iter::ch` |

Builds: `main-u2` is `harness/Cargo.toml`, 2 units.

The harness prunes a user table: rows whose two vectors are both empty give their 20-byte key, over a compact form
(`VecDeque<([u8; 20], Account)>`, 112-byte rows) and a tree form, collected into a `Vec` and into a `BTreeSet`.

- 0x5448fe0 and 0x5449990 (1,250 bytes each) are the closure of `rayon_core::join::join_context` that `Chain::drive_unindexed`
  starts for the two slices of a `VecDeque`: `injected` is a live argument, job B is an `Option` of a producer/consumer capture that is
  checked before use, and both results are `LinkedList<Vec<[u8; 20]>>`. Each calls its own bridge helper (0x5b3b930, 0x5b34860, 978 bytes,
  not matched here), its own `StackJob::execute` (0x56629a0, 0x565e5f0) and `run_inline` (0x54473b0, 0x5447e40).
- 0x2e41cf0 and 0x2e41e50 (351 bytes each) are `Chain::drive_unindexed` itself: length of both sides, `rayon_core::join`, then
  `LinkedList::append`. The worker lookup reads the thread-local at fs:-1160 in place; the node calls 0x29570e0 and 0x29552b0 (the join
  closures, 1,634 bytes, still open) and the cold and cross-registry paths.
- Observed: the two calls of every pair have distinct callees, so each pair is two monomorphic copies of one function. Which map types
  they belong to is not shown by these bytes; the element type is an example of the observed key size.
- Build device: 2 codegen units for the harness crate. At 1 unit and at 4 to 64 units the bodies differ from the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 31 referenced symbols: 19 equal body; 9 different body; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8;` | `0x5b34860` | nothing | different body: 851 bytes built, 978 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8;` | `0x5b3b930` | nothing | different body: 851 bytes built, 978 in the node |
| `rayon_core::join::join_context::<rayon_core::join::join::call<alloc::collections::linked_l` | `0x29552b0` | nothing | different body: 1206 bytes built, 1634 in the node |
| `rayon_core::join::join_context::<rayon_core::join::join::call<alloc::collections::linked_l` | `0x29570e0` | nothing | different body: 1206 bytes built, 1634 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x54473b0` | exact copy of node115-abci-begin-compact-5447e40; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 389 bytes built, 420 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5447e40` | Begin-block deque pruning inline job (RE-009-abci-begin-compact) | different body: 389 bytes built, 420 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x565e5f0` | Rayon queued job over borrowed deque slices (RE-009-abci-begin-queued) | different body: 753 bytes built, 778 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x56629a0` | exact copy of node115-abci-begin-queued-565e5f0; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 753 bytes built, 778 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-deque-chain/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-deque-chain/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
