# Rayon joins that collect user rows and checked action groups

- Component: foundation; dependencies: rust-core, vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `15349b1241`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 8 complete functions of the node (6,193 bytes, 5,650 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x231f5e0` | 319 | main-u5 | `<rayon::iter::collect::consumer::CollectResult<(&alloc::vec::Vec<[u64; 45]>, alloc::vec::Vec<node115_abci_row_jobs::Checked>)> as rayon::iter::plumbin` |
| `0x29e5b10` | 300 | main-u5 | `core::ptr::drop_in_place::<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<rayon::iter::collect::consum` |
| `0x54453b0` | 467 | main-u2 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<rayon::iter::collect::consumer::CollectResult<node115_` |
| `0x5445f60` | 467 | main-u2 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<rayon::iter::collect::consumer::CollectResult<node115_` |
| `0x5446490` | 467 | main-u2 | `<rayon_core::job::StackJob<rayon_core::latch::SpinLatch, rayon_core::join::join_context::call_b<rayon::iter::collect::consumer::CollectResult<node115_` |
| `0x544ad10` | 1,391 | main-u4 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<[u8; 20]>, rayon::iter::map::MapCon` |
| `0x544d480` | 1,391 | main-u4 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<[u8; 20]>, rayon::iter::map::MapCon` |
| `0x544df40` | 1,391 | main-u4 | `rayon_core::join::join_context::<rayon::iter::plumbing::bridge_producer_consumer::helper<rayon::vec::DrainProducer<[u8; 20]>, rayon::iter::map::MapCon` |

Builds: `main-u5` is `harness/Cargo.toml`, 5 units; `main-u2` is `harness/Cargo.toml`, 2 units; `main-u4` is `harness/Cargo.toml`, 4 units.

The harness contains two parallel maps that collect into a `Vec`: one 136-byte row per 20-byte key, and one checked row per action of a
group. It compares the rayon-core code around their recursive helpers, which other packets hold or list as open.

- Rows. 0x544ad10, 0x544d480 and 0x544df40 (1,391 bytes each) are the `join_context` closures of the helpers 0x5b3a940, 0x5b37760 and
  0x5b355d0 (RE-009-abci-row-bridge); 0x54453b0, 0x5446490 and 0x5445f60 (467 bytes) are `StackJob::run_inline` of the same three
  jobs. The three copies differ in their call targets only.
- Groups. A group is a 32-byte pair of a vector reference and an owned vector; its map zips 360-byte actions with 112-byte prior results,
  counts them and stores 144-byte rows. This shape gives 0x231f5e0 (319 bytes, `Folder::consume_iter` of the collect result over 32-byte
  groups) and 0x29e5b10 (300 bytes, drop of the queued half of a group join).
- Equal but not registered here: the same builds also emit `StackJob::execute` 0x5663700, 0x566c6c0 and 0x56670d0 (836 bytes) of the row
  jobs and the `join_context` closures 0x54511c0 and 0x544a360 (1,536 bytes) and 0x544f810 and 0x544c400 (1,667 bytes) of the group
  maps, equal outside the relocation fields. The thread-local field check of `tools/byte_progress.py` accepts only `mov r12, rdx` between
  the two panic-count instructions; these seven bodies have `mov rcx, rdx` or two stack stores there, so they stay open.
- Observed: item sizes, field offsets, drop order, call targets and panic locations. Inferred: the type and function names. The types
  follow RE-009-abci-row-bridge and RE-009-node115-abci-group-identity; the called lookups and checks are stand-ins without a body.
- What decided the match: the `run_inline` and `join_context` copies pass the consumer to the helper by pointer without a stack copy. LLVM
  does this only when the caller sees that the helper does not capture the pointer. That attribute is inferred in the unit of the
  helper and reaches `rayon_core::job` when ThinLTO imports the small driver that calls the helper. In the harness the driver is
  therefore started inside a job (`Queued`), which stands for the driver calls that share a unit with `rayon_core::job` in the node.
- Build devices: 2, 4 and 5 codegen units; the filler `long_join` (with `weight` in the second crate `base`), which keeps
  `rayon_core::job` and `rayon_core::registry` in units of their own; `Queued`; `#[inline(never)]` on the entry points and stand-ins.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 35 referenced symbols: 24 equal body; 5 different body; 4 not compiled by this harness; 2 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<[u8; 2` | `0x5b355d0` | Rayon recursive row bridge from (RE-009-abci-row-bridge) | different body: 553 bytes built, 1025 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<[u8; 2` | `0x5b37760` | Rayon recursive row bridge from (RE-009-abci-row-bridge) | different body: 553 bytes built, 1025 in the node |
| `rayon::iter::plumbing::bridge_producer_consumer::helper::<rayon::vec::DrainProducer<[u8; 2` | `0x5b3a940` | Rayon recursive row bridge from (RE-009-abci-row-bridge) | different body: 553 bytes built, 1025 in the node |
| `<crossbeam_deque::deque::Worker<rayon_core::job::JobRef>>::resize` | `0x4e2cdf0` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque15Worker$LT$T$GT$6resize17h003 (RE-002-node115-zforks-wave3-byte-matches) | different body: 644 bytes built, 1036 in the node |
| `<crossbeam_deque::deque::Stealer<rayon_core::job::JobRef>>::steal` | `0x4e2d200` | crossbeam-deque (0.8.5) _ZN15crossbeam_deque5deque16Stealer$LT$T$GT$5steal17hb2d (RE-002-node115-tokio-rayon-crossbeam-link) | different body: 482 bytes built, 480 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`crossbeam-deque/src/deque.rs`, `rayon-core/src/job.rs`, `rayon-core/src/sleep/counters.rs`, `rayon/src/iter/collect/consumer.rs`, `rayon/src/iter/plumbing/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-abci-row-jobs/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-abci-row-jobs/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
