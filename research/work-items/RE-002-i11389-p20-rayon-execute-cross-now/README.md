# RE-002 · rayon-core StackJob::execute for a cross-registry install job (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match** (equal outside the recorded relocation fields; not raw-equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | window |
| --- | ---: | ---: | --- | --- |
| `0x5668dc0..0x566903b` | 635 | 572 | all (19 fields) | new: `node115-i11389-p20-rayon-execute-cross-now-5668dc0` |

The body is `<rayon_core::job::StackJob<SpinLatch, F, R> as Job>::execute` from rayon-core 1.12.1: the job that
`Registry::in_worker_cross` builds when `ThreadPool::install` is called from a worker of another pool. Upstream
generic code: component `foundation`, dependency `vendored-crates`. Not first-party credit. The install closure F,
its result type R and the caller belong to first-party code that is not identified here.

## Observations (from #115 bytes; commands and output in offline.log)

- `func.take()` reads job+0x40 and clears it; `None` calls `core::option::unwrap_failed` with the Location at
  `0x64ab630` (`z_vendor/rayon-core/src/job.rs` line 119 column 46).
- A null `WORKER_THREAD_STATE` (`fs:-1160`) panics with `assertion failed: injected && !worker_thread.is_null()`
  (`0x928cb4`) at `z_vendor/rayon-core/src/registry.rs` line 546 column 17 (`0x64a88c8`): the assertion of
  `in_worker_cross`.
- F holds one pointer r; with t = `*(r + 0x450)` the closure reads the words at t+0x10, t+0x18, t+0x28, t+0x10e8,
  t+0x10f0 and 12 bytes at t+0x60, and calls `chrono::Utc::now` (GOT slot `0x64e0990`, registered
  `node115-thinlto-1629690`) into a 12-byte stack slot. R is 64 bytes: words from t+0x10e8 / t+0x10f0 / t+0x18 /
  t+0x10 / t+0x28, then the 12 bytes from t+0x60 and the 12-byte `Utc::now` result.
- The JobResult tag is the first word of R. The drop of the old result skips tags 0 to 3 and frees the
  `Box<dyn Any>` for 4; the unwind path stores 4 (`Panic`). So the first field of R uses the values 0 and 1 of a
  full word (`None` = 2), which an `Option<u64>`-shaped field gives.
- `SpinLatch::set` follows: for a cross latch (job+0x60) the registry `Arc` (job+0x48) is cloned, the core latch
  (job+0x50) is swapped to 3, a previous 2 (sleeping) calls `Sleep::wake_specific_thread` (`0x5bc0de0`, registered
  `node115-thinlto-5bc0de0`) on registry+0x1d8 with the worker index from job+0x58, and the clone is dropped
  (`Arc::drop_slow` through `0x64e0be0`).
- The census prints where every relocation field of #115 points (offline.log). Every direct call and GOT slot lands
  on the callee the probe symbol names. The `WORKER_THREAD_STATE` field is a `R_X86_64_GOTTPOFF` in the object,
  recorded with the named relaxation `gottpoff-ie-le`.

## Harness

[harness/](harness/) is a bin crate (rayon-core 1.12.1, tikv-jemallocator 0.6.0, chrono 0.4.41 with `clock` and
`std`; ThinLTO, overflow checks, default 16 codegen units). `main` calls `run3(&a, s)` from inside `b.install`,
so `a.install` runs on a worker of pool b and takes `in_worker_cross`. S, T and R are layout stand-ins
(inference), not the node types; `Utc::now` is called through the GOT, so the chrono version does not enter the
compared bytes. Negative control (one scratch build, not in offline.log): with a three-variant `enum E { A(u64), B(u64),
C(u64) }` in place of `Option<u64>` and the struct literal in declaration order (e, a, b, c), the body is 626
bytes, with a 32-bit tag compare and the t+0x10e8 loads first. The two changes were not tested separately.

## Reproduce

    P=research/work-items/RE-002-i11389-p20-rayon-execute-cross-now
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/data.py

offline.log is the full run: two independent builds (A, B) for `--generate`, the plain recheck, a third clean
build (C) for `--rebuild`, then `data.py`. The registry row
(`research/byte-windows/dep-p20-rayon-execute-cross-now.json`) stores the unlinked harness body; its relocation
fields hold zeros, not values copied from #115.
