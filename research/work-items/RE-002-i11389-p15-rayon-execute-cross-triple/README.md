# RE-002 · rayon-core StackJob::execute for a cross-registry install job returning a three-word enum variant (issue 11389)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed. Taken by vendored-crates-p15 from the vendored-crates-p20 list (p15's own list
has no open function left that this session could close).

Status: **one new window, relocation-qualified match** (equal outside the recorded relocation fields; not raw-equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | window |
| --- | ---: | ---: | --- | --- |
| `0x5663a50..0x5663be7` | 407 | 349 | all (17 fields) | new: `node115-i11389-p15-rayon-execute-cross-triple-5663a50` |

The body is `<rayon_core::job::StackJob<SpinLatch, F, R> as Job>::execute` from rayon-core 1.12.1, for the job that
`Registry::in_worker_cross` builds when `ThreadPool::install` runs on a worker of another pool. Upstream generic
code: component `foundation`, dependency `vendored-crates`. Not first-party credit. The install closure F, its
result type R and the caller belong to first-party code that is not identified here.

## Observations (from #115 bytes; commands and output in offline.log)

- `func.take()` reads job+0xa0 and clears it; `None` calls `core::option::unwrap_failed` (Location 0x64ab630). A
  null `WORKER_THREAD_STATE` (`fs:-1160`) panics with the `in_worker_cross` assertion (0x928cb4, Location 0x64a88c8).
- F holds one pointer r. With t = `*(r + 0x450)` the closure reads the words at t+0x10, t+0x18 and t+0x20 and calls
  nothing. The result is written as the tag word 0x8000000000000000 at job+0 and the words t+0x18, t+0x20, t+0x10 at
  job+8, +0x10, +0x18, after the old result is dropped by a direct call to 0x5641e30 (`drop_in_place::<JobResult<R>>`,
  not registered).
- The unwind path stores 0x8000000000000007 (`JobResult::Panic`). 0x5641e30 maps the first word w to the JobResult
  variant as `w > 0x8000000000000004 ? w - 0x8000000000000005 : 1` (None = ..05, Ok = 1, Panic = ..07). So R is an
  enum whose dataful variant starts with a capacity word (a Vec or String) and which has five more variants with the
  niche tags 0x8000000000000000..0x8000000000000004 and no drop; the closure returns the first of them. R plus JobResult
  is 0xa0 bytes (F follows at job+0xa0). These are read from the disassembly of 0x5641e30 during this session; that
  listing is not in offline.log, and the drop is not part of the compared window.
- `SpinLatch::set` follows as in the other cross jobs: registry `Arc` (job+0xa8) cloned when the cross flag (job+0xc0)
  is set, core latch (job+0xb0) swapped to 3, a previous 2 calls `Sleep::wake_specific_thread` (0x5bc0de0) on
  registry+0x1d8 with the worker index from job+0xb8, the clone dropped via `Arc::drop_slow` (GOT 0x64e0be0).
- The census prints where every relocation field of #115 points. Every direct call and GOT slot lands on the callee
  the probe symbol names; 0x5641e30 has no registered window.

## Harness

[harness/](harness/) is the bin crate of
[RE-002-i11389-p20-rayon-execute-cross-now](../RE-002-i11389-p20-rayon-execute-cross-now/) (rayon-core 1.12.1,
tikv-jemallocator 0.6.0; ThinLTO, overflow checks, default 16 codegen units; same Cargo.toml and Cargo.lock, so the
unused chrono dependency stays in the graph) with a new `main.rs`. `main` calls `run3(&a, s)` inside `b.install`,
so `a.install` takes `in_worker_cross`. Stand-ins (inference, not the node types): `S` puts the pointer t at +0x450,
`T` has the three words at +0x10/+0x18/+0x20, and

    pub enum Inner { P(Vec<[u64; 9]>, Vec<[u64; 9]>, [u64; 11]), Q(Box<[u8; 0x1830]>), Y(String) }
    pub enum R { B(u64, u64, u64), C(u64), D(u64), E(u64), F(u64), A(Vec<u8>, Inner) }

`Inner` only gives R its 160-byte size and a drop that rustc keeps out of line; the node's drop frees Vecs of
72-byte elements and a 0x1830-byte box, which suggested these shapes. The closure returns `R::B(t.b, t.c, t.a)`.
This was the first stand-in tried; no variants were tested.

## Reproduce

    P=research/work-items/RE-002-i11389-p15-rayon-execute-cross-triple
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"

offline.log is the full run: two independent builds (A, B), `--survey`, `--generate` from A and B, the plain recheck,
a third clean build (C) and `--rebuild`. The registry row (`research/byte-windows/dep-p15-rayon-execute-cross-triple.json`)
stores the unlinked harness body; its relocation fields hold zeros, not values copied from #115.
