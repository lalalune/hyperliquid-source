# RE-002 · rayon-core StackJob::execute for a cross-registry install job returning a bool (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match** (equal outside the recorded relocation fields; not raw-equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | window |
| --- | ---: | ---: | --- | --- |
| `0x566b610..0x566b7fb` | 491 | 431 | all (18 fields) | new: `node115-i11389-p20-rayon-execute-bool-cross-566b610` |

The body is `<rayon_core::job::StackJob<SpinLatch, F, bool> as Job>::execute` from rayon-core 1.12.1: the job that
`Registry::in_worker_cross` builds when `ThreadPool::install` is called from a worker of another pool. Upstream
generic code: component `foundation`, dependency `vendored-crates`. Not first-party credit.

It is the cross-path sibling of `0x5661470` (packet RE-002-i11389-p20-rayon-execute-bool, the in_worker_cold job):
the same install closure F, which captures one reference r and returns the bool at `(*(r + 0x450)) + 0xb9a`. The
harness and census are copied from that packet unchanged except for TARGETS, PREFIX, SHARD, the label and the
docstring; the one `run2` instantiation of `ThreadPool::install` emits both jobs even though `main` only calls it
from a non-worker thread. F and the first-party caller are not identified here; S and U in the harness are layout
stand-ins (inference), not the node types.

## Observations (from #115 bytes; commands and output in offline.log)

- `func.take()` reads job+0 and clears it; `None` calls `core::option::unwrap_failed` with the Location at
  `0x64ab630` (`z_vendor/rayon-core/src/job.rs` line 119 column 46).
- A null `WORKER_THREAD_STATE` (`fs:-1160`) panics with `assertion failed: injected && !worker_thread.is_null()`
  (`0x928cb4`) at `z_vendor/rayon-core/src/registry.rs` line 546 column 17 (`0x64a88c8`): the assertion of
  `in_worker_cross`.
- JobResult<bool> is a byte tag at job+8 (Ok = 1, Panic = 2; tags below 2 skip the old-result drop) with the bool at
  job+9 and the `Box<dyn Any>` panic payload at job+0x10/0x18.
- `SpinLatch::set` follows: registry `Arc` at job+0x20 (cloned when the cross flag at job+0x38 is set), core latch at
  job+0x28 swapped to 3, a previous 2 calls `Sleep::wake_specific_thread` (`0x5bc0de0`) on registry+0x1d8 with the
  worker index from job+0x30, and the clone is dropped (`Arc::drop_slow` through GOT slot `0x64e0be0`).
- The census prints where every relocation field of #115 points (offline.log). Every direct call and GOT slot lands
  on the callee the probe symbol names.

## Reproduce

    P=research/work-items/RE-002-i11389-p20-rayon-execute-bool-cross
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/data.py

offline.log is the full run: two independent builds (A, B) for `--generate`, the plain recheck, a third clean
build (C) for `--rebuild`, then `data.py`. The registry row (`research/byte-windows/dep-p20-rayon-execute-bool-cross.json`)
stores the unlinked harness body; its relocation fields hold zeros, not values copied from #115.
