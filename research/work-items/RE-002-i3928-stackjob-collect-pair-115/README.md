RE-002 / issue 3928: rayon-core StackJob drop glue for a pair of collect results
================================================================================

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Credit: dependency `vendored-crates` (rayon-core 1.12.1 drop glue), component `foundation` (as their callers,
the same rule as RE-002-node115-deps-wave-join-jobdrops).

Result
------

2 complete FDEs, 754 bytes, match compiled `core::ptr::drop_in_place<rayon_core::job::StackJob<L, F, R>>` bodies
outside their relocation fields (relocation-qualified); 658 bytes are raw-equal. Both extents were unregistered;
overlaps.py prints nothing ([offline.log](offline.log)).

| Window | Size | Raw-equal | Latch | Caller (registered) |
|---|---:|---:|---|---|
| 0x3d05af0 | 377 | 329 | `SpinLatch` (`Registry::in_worker_cross`) | 0x3b90151 in rayon-core `in_worker_cross` (dep-vendored-crates-01.json) |
| 0x3f36520 | 377 | 329 | `LatchRef<LockLatch>` (`Registry::in_worker_cold`) | 0x3f13a9a in std `LocalKey::with` (deps-wave-3929.json) |

0x3d05af0 was on the staking-p01 part list (allocated by address proximity). 0x3f36520 was not; it is the cold
twin of the same `ThreadPool::install` and comes out of the same build.

Observations (from the node bodies)
-----------------------------------

- `func` (the closure, no drop glue) fills 0..0x78; `JobResult` tag word at +0x78 (0 None, 1 Ok, 2 Panic).
  Ok holds two `CollectResult`-shaped triples (start, total_len, initialized_len) at +0x80 and +0x98; each drop walks
  `initialized_len` elements of 0x28 bytes and calls an out-of-line element drop on element+0x10.
  Panic holds `Box<dyn Any + Send>` at +0x80 / +0x88. The in_worker_cross caller copies 0x78 bytes of closure into
  the job (0x3b8ff70 .. 0x3b90002 in the node).
- The element drop 0x392ffe0 is B-tree map drop glue (leaf length u16 at +0x16a, leaf size 0x170).

Build
-----

[src/main.rs](src/main.rs) is RE-002-node115-deps-wave-join-jobdrops/src/main.rs plus `Row` (a 40-byte element
owning a `BTreeMap`), `Rows` (a CollectResult-shaped triple whose drop drops `initialized_len` rows) and
`cross::<15>`: an install into a second pool from inside a worker of the first, whose closure is 15 words
(0x78 bytes) and returns `(Rows, Rows)`, while the outer install returns `()`. Probe note (exploratory builds,
not logged and not part of the evidence): when the outer install also returned the pair, `JobResult<(Rows, Rows)>`
drop stayed out of line and no 377-byte StackJob drop was emitted. The census records the codegen-unit count of
each selected body (16 for both).

Limits
------

- L, F and R are stand-ins. A match fixes layout, niche and drop shape. It does not name the node closure, the
  element type or the collected iterator, and the labels say so.
- Relocation fields (the element drop call, the GOT call to the deallocator, `_Unwind_Resume`) are masked;
  `relocations` in census.json are the compiled fields. Their #115 destinations are not checked against a callee.
- One build pair was compared (two identical builds, offline.log). No component gate changes.
  rayon-core is MIT OR Apache-2.0; the probe and scripts are MIT.

Replay
------

Linux x86-64, Python 3.12, rustc and cargo 1.95.0, vendored crates under `src/net-utils/vendor`. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
bash research/work-items/RE-002-i3928-stackjob-collect-pair-115/build.sh work/sc1
bash research/work-items/RE-002-i3928-stackjob-collect-pair-115/build.sh work/sc2
python3 research/work-items/RE-002-i3928-stackjob-collect-pair-115/census.py --write work/sc1 work/sc2
python3 research/work-items/RE-002-i3928-stackjob-collect-pair-115/census.py
python3 research/work-items/RE-002-i3928-stackjob-collect-pair-115/callers.py 3d05af0 3f36520
python3 tools/run_tests.py --only tests/test_stackjob_collect_pair_115.py
```
