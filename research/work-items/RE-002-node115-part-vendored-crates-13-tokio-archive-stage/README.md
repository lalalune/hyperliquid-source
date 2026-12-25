# RE-002 part vendored-crates-13: tokio Core::set_stage for the archive range-read task (0x2b316b0)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 1 complete FDE that had no window, `0x2b316b0` (351 bytes, 301 raw-equal, 12 relocation fields masked),
  relocation-qualified, dependency `vendored-crates` (tokio 1.53.1 generic code, not first-party credit).

## What the window is

`tokio::runtime::task::core::Core<BlockingTask<F>, BlockingSchedule>::set_stage`: `TaskIdGuard` enter through the
`CONTEXT` thread-local, drop of the old 64-byte `Stage` in place, copy of the new one, guard exit.

Observations (offline.log):
- Two independent builds at codegen-units 16 (tm-8, tm-9) select the same body; every byte outside the 12
  relocation fields equals node #115.
- The matched harness function references
  `drop_in_place::<Result<Vec<p13n::arch::Row>, JoinError>>` and
  `drop_in_place::<Stage<BlockingTask<p13n::arch::range::{closure}::{closure}>>>`, so it is the instance for the
  harness range task.
- In node #115 the old-stage drop reads the closure as a `Vec<u8>` at +0 (its capacity carries the
  `Option` niche of `BlockingTask`) and an `Arc` at +0x18, and drops `Finished` through 0x2aa2690.

Harness `n/src/arch.rs` gives the closure the layout of `range_query_inclusive` in
[src/node115-db/archive-block/async_reader.rs](../../../src/node115-db/archive-block/async_reader.rs):
`move || reader.range_query_inclusive(start, end)` with `BlockReader { prefix: Vec<u8>, db: Arc<_>, kind }`,
56 bytes. `Row`, `Db2` and `Kind` are stand-ins, not the node types; only their sizes and drop shapes matter here.

Inferences, not proved: 0x2aa2690 is registered as `Range worker result release` by
[RE-009-node115-archive-task-ownership](../RE-009-node115-archive-task-ownership/README.md), which is why this
instance is attributed to the archive range task. The 10 callers of 0x2b316b0 are tokio task-harness functions of
the same task; they are not compared here.

Not done: relocation destinations are masked, not resolved. The harness also holds `kvs::read_rows`, aimed at
the sibling `0x2b30ad0` (440 bytes, `set_stage` for a closure `(Arc, Option<Box<[u8]>>)` whose `Finished`
drop 0x2aac2e0 tests byte tags 0x44 and 0x45). In this harness that `set_stage` is inlined into its callers, so
`0x2b30ad0` is not in `packet.json` `only` and is not claimed. The harness is the one from the
[timeout packet](../RE-002-node115-part-vendored-crates-13-tokio-timeout/README.md) plus `arch.rs` and `read_rows`.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-archive-stage/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-archive-stage/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-archive-stage/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_tokio_archive_stage_115.py
```

The first command verifies the stored records against the capture. `--build` needs network access to crates.io
(cargo fetch) and an empty OUT directory.
