# Rayon joins of the empty-account collect, copies that share a unit with the bridge helper

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9ed2a0bf52`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (6,504 bytes, 5,934 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2951590` | 1,618 | main | `rayon_core::join::join_context closure over drained (key, account) references, empty-account keys collected into lists; first of two copies` |
| `0x29552b0` | 1,634 | main | `rayon_core::join::join_context closure of Chain::drive_unindexed over the two slices of a key-account deque; first of two copies` |
| `0x2955920` | 1,618 | main | `rayon_core::join::join_context closure over drained (key, account) references, empty-account keys collected into lists; second of two copies` |
| `0x29570e0` | 1,634 | main | `rayon_core::join::join_context closure of Chain::drive_unindexed over the two slices of a key-account deque; second of two copies` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

The harness collects the 20-byte keys of the rows whose two table lengths are both zero, over a compact table (`VecDeque<(key, account)>`,
112-byte rows) and over a tree table (`BTreeMap<key, account>`), once into a `Vec` and once into a `BTreeSet`. The source of the two collects is
that of RE-002-node115-abci-prune-helpers, which holds the copies of a second crate of the node.

- 0x2951590 and 0x2955920 (1,618 bytes) join the two halves of a drained vector of (key, account) reference pairs. The bridge helpers
  0x29fa380 and 0x29fbe00 call them. They were registered before as unequal rows; this packet replaces those rows.
- 0x29552b0 and 0x29570e0 (1,634 bytes) join the two slices of the ring buffer (`Chain::drive_unindexed`, 0x2e41e50 and 0x2e41cf0 in
  RE-002-node115-rayon-deque-chain). Each half calls the slice helper 0x29f8bc0 or 0x29fb660 with a split count read from the registry.
- All four return two `LinkedList<Vec<key>>` and contain `StackJob::run_inline` and the drop of the job result.
- 0x2951590 and 0x2955920 also take a flag (ecx, stored at +0x11) that says whether the caller was injected: the helpers 0x29fa380 and
  0x29fbe00 pass 0, the queued jobs 0x2a11100, 0x2a18b40, 0x2a14e20 and 0x2a167f0 pass 1. 0x29552b0 and 0x29570e0 take no such flag:
  they overwrite rcx at +0x23 without reading it.
- `Worker::pop`, `Stealer::steal`, `Worker::resize` and `LinkedList::drop` stay calls.

Observed: offsets, sizes, call targets, panic locations. Inferred: the names, and that the two words tested by the filter are table lengths.

What decided the match is the split into codegen units. In this part of the node one unit holds `rayon_core::job`, `rayon_core::registry`, the
join closures, `rayon::iter::plumbing` and `rayon::vec`, so each closure exists once and serves the helper and the queued jobs.
`alloc::collections::linked_list` is in another unit. The bridge helpers 0x29fa380 (1,079 bytes) and 0x29f8bc0 (883 bytes) are not equal in this
build and stay open.

Build devices: 3 codegen units and fillers that only add weight to modules (`long_list`, `long_vec`, `long_join`, `long_plumbing`, `long_filter`,
`long_extend`, with `weight` and `step` in the second crate `base`); `RawVec::grow_one` for the key type is instantiated in `base`;
`#[inline(never)]` on the entry points. They say nothing about the node's own source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 30 referenced symbols: 22 equal body; 3 different body; 2 same length; 2 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&[u8;` | `0x29fa380` | bound to symbol /^_RINvNvNtNtCs[0-9A-Za-z]+_5rayon4iter8plumbing24bridge_produce (RE-002-node115-chain-joins-shared-unit) | different body: 997 bytes built, 1079 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&[u8;` | `0x29fbe00` | bound to symbol /^_RINvNvNtNtCs[0-9A-Za-z]+_5rayon4iter8plumbing24bridge_produce (RE-002-node115-chain-joins-shared-unit) | different body: 997 bytes built, 1079 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8;` | `0x29f8bc0` | bound to symbol /^_RINvNvNtNtCs[0-9A-Za-z]+_5rayon4iter8plumbing24bridge_produce (RE-002-node115-chain-joins-shared-unit) | same length, 137 fixed bytes differ |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u8;` | `0x29fb660` | bound to symbol /^_RINvNvNtNtCs[0-9A-Za-z]+_5rayon4iter8plumbing24bridge_produce (RE-002-node115-chain-joins-shared-unit) | same length, 137 fixed bytes differ |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x2d0ecc0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17hde8 (RE-002-node115-rust-tls-runtime-census) | different body: 644 bytes built, 547 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/plumbing/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-chain-joins-shared-unit/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-chain-joins-shared-unit/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
