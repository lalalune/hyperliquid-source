# Rayon jobs of three parallel checks that stop at the first error

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `15faea33ad`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 11 complete functions of the node (12,857 bytes, 12,003 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x54456c0` | 408 | main-u6 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<core::result::Result<(), node115_timeout_verify_jobs::` |
| `0x54468a0` | 416 | main-u6 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<core::result::Result<(), node115_timeout_verify_jobs::` |
| `0x5447ff0` | 440 | main-u6 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<core::result::Result<(), node115_timeout_verify_jobs::` |
| `0x544b280` | 1,594 | main-u6 | `rayon_core::join::join_context::<rayon_core::join::join::call<core::result::Result<(), node115_timeout_verify_jobs::Fault>, <rayon::iter::chain::Chain` |
| `0x54517c0` | 1,577 | main-u6 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<([u64; 3],` |
| `0x54532c0` | 1,415 | main-u6 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<(&[u64; 3], &[u64; 10])>, rayon::it` |
| `0x59defb0` | 1,472 | main-u4 | `rayon_core::join::join_context::<rayon_core::join::join::call<core::result::Result<(), node115_timeout_verify_jobs::Fault>, <rayon::iter::chain::Chain` |
| `0x59e4d50` | 1,396 | main-u4 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::slice::IterProducer<([u64; 3],` |
| `0x59e6a90` | 1,396 | main-u4 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<(&[u64; 3], &[u64; 10])>, rayon::it` |
| `0x5b37b70` | 1,444 | main-u4 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::slice::IterProducer<([u64; 3],` |
| `0x5b3bd10` | 1,299 | main-u4 | `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<(&[u64; 3], &[u64; 10])>, rayon::iter::map::MapConsumer<rayon::ite` |

Builds: `main-u6` is `harness/Cargo.toml`, 6 units; `main-u4` is `harness/Cargo.toml`, 4 units.

Three parallel checks that stop at the first error, as `par_iter().try_for_each(check)` over a table: a ring buffer (two slices of
104-byte entries, a 24-byte key and an 80-byte value) or a tree, whose entries rayon first collects into a vector of reference pairs.

Observed in node #115:

- 0x5b37b70 (1,444 bytes) and 0x5b3bd10 (1,299 bytes) are the bridge helpers of the 104-byte slice items and of the drained 16-byte
  reference pairs. They call the `TryReduceFolder` loops 0x564c120 and 0x564c4b0, which call the closure 0x5942cc0 once per entry
  (RE-008-node115-consensus-timeout-sig-closure: the signature check of a timeout certificate).
- The `join_context` closures exist twice: 0x544b280 (1,594), 0x54517c0 (1,577) and 0x54532c0 (1,415) next to the jobs, 0x59defb0 (1,472),
  0x59e4d50 (1,396) and 0x59e6a90 (1,396) next to the registry. 0x544b280 and 0x59defb0 join the two halves of the ring buffer.
- 0x5447ff0 (440), 0x54468a0 (416) and 0x54456c0 (408) are `StackJob::run_inline` of the three jobs.
- The result is a 72-byte enum with a one-byte tag: 0..=0x2d are 46 error variants, 0x2e is `Ok(())`, 0x2f and 0x31 are the `None` and
  `Panic` states of the job result. Only the variants 0x10 (two buffers at +8 and +0x20), 0x13 and 0x20 (one buffer at +8) own memory.

Equal but not registered here: the same builds also emit `StackJob::execute` 0x5663bf0 (864), 0x5664ce0 (908) and 0x5660fb0 (816) of
these jobs, equal outside the relocation fields. The thread-local field check of `tools/byte_progress.py` accepts only `mov r12, rdx`
between the two panic-count instructions; these bodies store both registers to the stack there, so they stay open.

Inferred: the element types, the names of the error variants and the four steps of the closure. The steps are opaque stand-ins.

Build devices: the unit count; filler functions that make the units of `rayon_core::job`, `rayon_core::registry`,
`rayon::iter::try_reduce`, `alloc::raw_vec` and the crate root large, so that rustc keeps them apart as in the node; a second user of the
drop glue of the error enum among the jobs; `#[inline(never)]` stand-ins for the called first-party functions.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 42 referenced symbols: 27 equal body; 11 different body; 2 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rayon::iter::try_reduce::TryReduceFolder<rayon::iter::ParallelIterator::try_for_each::ok<` | `0x564c120` | nothing | different body: 862 bytes built, 909 in the node |
| `<rayon::iter::try_reduce::TryReduceFolder<rayon::iter::ParallelIterator::try_for_each::ok<` | `0x564c4b0` | nothing | different body: 879 bytes built, 893 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5447ff0` | nothing | different body: 186 bytes built, 440 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x54456c0` | nothing | different body: 148 bytes built, 408 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x54468a0` | nothing | different body: 148 bytes built, 416 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `<crossbeam_deque::deque::Stealer<rayon_core::job::JobRef>>::steal` | `0x4e2d200` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque16Stealer$LT$T$GT$5steal17hb2d (RE-002-node115-tokio-rayon-crossbeam-link) | different body: 482 bytes built, 480 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5663bf0` | nothing | different body: 612 bytes built, 864 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5660fb0` | nothing | different body: 618 bytes built, 816 in the node |
| `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::c` | `0x5664ce0` | nothing | different body: 680 bytes built, 908 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/plumbing/mod.rs`, `rayon/src/slice/mod.rs`, `rayon/src/vec.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-timeout-verify-jobs/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-timeout-verify-jobs/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
