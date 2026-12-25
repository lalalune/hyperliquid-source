# Rayon join, helper, registry and job code of the parallel pass over checked action groups

- Component: foundation; dependencies: vendored-crates. Issues: #11389 #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `367cdf6228`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (9,860 bytes, 8,916 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2953e40` | 2,736 | main | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<(&rayon_group_joins::Batch, alloc::` |
| `0x295b330` | 2,225 | main | `<rayon_core::registry::Registry>::in_worker_cold::<rayon_core::join::join_context<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::` |
| `0x295dcf0` | 1,936 | main | `<rayon_core::registry::Registry>::in_worker_cross::<rayon_core::join::join_context<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec:` |
| `0x29fa980` | 1,047 | main | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&rayon_group_joins::Batch, alloc::vec::Vec<core::result::Result<(` |
| `0x29fb9e0` | 1,044 | main | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::iter::enumerate::EnumerateProducer<rayon::iter::zip::ZipProducer<rayon::slice::IterPr` |
| `0x2a16bd0` | 872 | main | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<rayon::iter::collect::consumer::CollectResult<rayon_gr` |

Builds: `main` is `harness/Cargo.toml`, 3 units, flags `['--cfg=dp', '--cfg=du', '--cfg=dw', '--cfg=ga', '--cfg=ge', '--cfg=gf', '--cfg=gj', '--cfg=gp', '--cfg=gv']`.

The code runs `groups.into_par_iter().map(|g| prepare(engine, g)).collect::<Vec<_>>()`, where `prepare` runs a second parallel collect over
`actions.par_iter().zip(rows).enumerate()`. The batch runner 0x22ed710 (RE-009-node115-abci-batch-runner-parallel) is one user of it.

- 0x295b330 and 0x295dcf0: `Registry::in_worker_cold` and `Registry::in_worker_cross` of rayon-core 1.12.1 for the join over the groups.
- 0x29fa980 and 0x29fb9e0: `bridge_producer_consumer::helper` over the groups and over the zipped rows of one group.
- 0x2953e40: the join closure over the two halves of the groups.
- 0x2a16bd0: `StackJob::execute` for a half of the inner join.

Observed: 0x20-byte groups (a reference and a vector), 0x20-byte results (a reference and a vector of 144-byte rows), 112-byte results of a check with an owned error, the
drops of both halves of the join on the unwinding paths, call targets. Inferred: all names. The types are those of
RE-009-node115-abci-batch-runner/probe/run.rs; `ext` and `ext_check` are stand-ins that are only called.

**Build devices, not claims about the node.** Only the split into codegen units decides the rest. `src/glue.rs` steers it: fillers that compile to nothing keep modules apart or
glue them together (rustc merges small units into the N largest, each into the one that shares the most `#[inline]` items). The `--cfg` parts `g*` choose fillers, `d*` add users of
drop glue. The set was found by `hlm search`; parts that the build does not name are left over from it.

Open in this family: the join 0x2953550 over the zipped rows comes close in this harness (equal length) but is not equal and is not registered here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 56 referenced symbols: 42 equal body; 10 different body; 2 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<rayon::iter::enumerate::EnumerateProducer<rayon::iter::zip::Zip` | `0x29eab00` | Rust 1.95.0 ABCI owned group drop zip (RE-009-node115-abci-group-identity) | different body: 132 bytes built, 144 in the node |
| `core::ptr::drop_in_place::<rayon_core::join::join_context<rayon::iter::plumbing::bridge_pr` | `0x29e7d40` | batch runner parallel code: drop rayon_core..join..join_context$LT$rayon..iter.. (RE-009-node115-abci-batch-runner-parallel) | different body: 246 bytes built, 327 in the node |
| `core::ptr::drop_in_place::<rayon_group_joins::Status>` | `0x2308120` | Shared error drop on ABCI signer miss (RE-009-node115-abci-signer-cleanup) | different body: 205 bytes built, 479 in the node |
| `<rayon::iter::collect::consumer::CollectResult<(&rayon_group_joins::Batch, alloc::vec::Vec` | `0x231f5e0` | <rayon::iter::collect::consumer::CollectResult<(&alloc::vec::Vec<[u64; 45]>, all (RE-002-node115-abci-row-jobs) | different body: 489 bytes built, 319 in the node |
| `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<r` | `0x2953550` | nothing | different body: 2205 bytes built, 2275 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x2d0ecc0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17hde8 (RE-002-node115-rust-tls-runtime-census) | different body: 1036 bytes built, 547 in the node |
| `<crossbeam_deque::deque::Stealer<rayon_core::job::JobRef>>::steal` | `0x2d0eef0` | crossbeam-deque (0.8.5,0.8.6,0.8.8) _ZN15crossbeam_deque5deque16Stealer$LT$T$GT$ (RE-002-node115-rust-tls-runtime-census) | different body: 480 bytes built, 482 in the node |
| `<rayon::vec::DrainProducer<core::result::Result<(), rayon_group_joins::Status>> as core::o` | `0x2a02e40` | Rust 1.95.0 ABCI owned group drop drain producer [FDE twin of; relocation destin (RE-001-node115-foundation-fde-twins) | different body: 132 bytes built, 144 in the node |
| `rayon_core::latch::LockLatch::wait_and_reset` | `0x5bc0b40` | rayon-core (1.13.0) _ZN10rayon_core5latch9LockLatch14wait_and_reset17h92aa660161 (RE-002-node115-rayon-link) | different body: 595 bytes built, 590 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5bc2520` | alloc (rustc-1.95.0-sysroot) _ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h0736cf (RE-002-node115-rayon-link) | different body: 798 bytes built, 1178 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/collect/consumer.rs`, `rayon/src/iter/enumerate.rs`, `rayon/src/iter/plumbing/mod.rs`, `rayon/src/vec.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rayon-group-joins/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rayon-group-joins/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
