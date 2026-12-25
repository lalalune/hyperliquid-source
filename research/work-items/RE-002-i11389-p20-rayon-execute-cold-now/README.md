# RE-002 · rayon-core StackJob::execute for an injected (cold) install job (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match** (equal outside the recorded relocation fields; not raw-equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | window |
| --- | ---: | ---: | --- | --- |
| `0x56663b0..0x56665b1` | 513 | 458 | all (16 fields) | new: `node115-i11389-p20-rayon-execute-cold-now-56663b0` |

The body is `<rayon_core::job::StackJob<LatchRef<LockLatch>, F, R> as Job>::execute` from rayon-core 1.12.1: the
job that `Registry::in_worker_cold` builds when `ThreadPool::install` is called from a thread that is not a rayon
worker. Upstream generic code: component `foundation`, dependency `vendored-crates`. Not first-party credit.

It is the cold-path sibling of `0x5668dc0` (packet RE-002-i11389-p20-rayon-execute-cross-now, the in_worker_cross
job): the same install closure F and result R, so the harness and census are copied from that packet unchanged
except for TARGETS, PREFIX, SHARD, the label and the docstring. The one `run3` instantiation of `ThreadPool::install`
emits both jobs. F, R and the first-party caller are not identified here; S, T and R in the harness are layout
stand-ins (inference), not the node types.

## Observations (from #115 bytes; commands and output in offline.log)

- `func.take()` reads job+0x48 and clears it; `None` calls `core::option::unwrap_failed` with the Location at
  `0x64ab630` (`z_vendor/rayon-core/src/job.rs` line 119 column 46).
- A null `WORKER_THREAD_STATE` (`fs:-1160`) panics with `assertion failed: injected && !worker_thread.is_null()`
  (`0x928cb4`) at `z_vendor/rayon-core/src/registry.rs` line 521 column 21 (`0x64a88b0`): the assertion of
  `in_worker_cold` (the cross job uses line 546, `0x64a88c8`).
- The closure body (loads at t+0x10, 0x18, 0x28, 0x10e8, 0x10f0, 12 bytes at t+0x60, `chrono::Utc::now` through GOT
  slot `0x64e0990`) and the 64-byte JobResult at job+0 are the same as in 0x5668dc0.
- The latch is a `LatchRef<LockLatch>` pointer at job+0x40; `LatchRef::set` is a direct call to `0x565be80`
  (registered `node115-conc-w17-565be80`).
- The census prints where every relocation field of #115 points (offline.log). Every direct call and GOT slot lands
  on the callee the probe symbol names.

## Reproduce

    P=research/work-items/RE-002-i11389-p20-rayon-execute-cold-now
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/data.py

offline.log is the full run: two independent builds (A, B) for `--generate`, the plain recheck, a third clean
build (C) for `--rebuild`, then `data.py`. The registry row (`research/byte-windows/dep-p20-rayon-execute-cold-now.json`)
stores the unlinked harness body; its relocation fields hold zeros, not values copied from #115.
