# RE-002 · rayon-core StackJob::execute for an install job returning bool (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match** (equal outside the recorded relocation fields; not raw-equal).

| #115 FDE | bytes | raw equal | equal outside relocation fields | only reference | window |
| --- | ---: | ---: | --- | --- | --- |
| `0x5661470..0x56615e8` | 376 | 324 | all | `lea` at `0x4f0a438` (in fn `0x4f0a400`, a `LocalKey::with` instance) | new: `node115-i11389-p20-rayon-execute-bool-5661470` |

The body is `<rayon_core::job::StackJob<LatchRef<LockLatch>, F, bool> as Job>::execute` from rayon-core 1.12.1: the
job that `Registry::in_worker_cold` builds for `ThreadPool::install` when called from outside the pool. Upstream
generic code: component `foundation`, dependency `vendored-crates`. Not first-party credit. The install closure F
and its caller belong to first-party code that is not identified here.

## Observations (from #115 bytes; commands and output in offline.log)

- `func.take()` reads job+0x8 and clears it; `None` calls `core::option::unwrap_failed` with the Location at
  `0x64ab630` (`z_vendor/rayon-core/src/job.rs` line 119 column 46).
- The rayon `WORKER_THREAD_STATE` TLS slot is read through `mov $-0x488,%rcx; cmpq $0,%fs:(%rcx)`. When it is null
  the body panics with `assertion failed: injected && !worker_thread.is_null()` (`0x928cb4`, 0x36 bytes) at
  `z_vendor/rayon-core/src/registry.rs` line 521 column 21 (`0x64a88b0`): the assertion of `in_worker_cold`.
- The closure result is one byte: F holds one pointer r, and R = `*(*(r + 0x450) + 0xb9a)` as `bool`. The old
  JobResult (tag at job+0x10, `Panic` when the tag is 2 or more) is dropped through its `Box<dyn Any>` vtable and
  `_rjem_sdallocx`, then `JobResult::Ok` (tag 1, value at job+0x11) is stored and `LatchRef<LockLatch>::set`
  (`0x565be80`, registered `node115-conc-w17-565be80`) is called with job+0x0.
- The census prints where every relocation field of #115 points (offline.log). Every direct call and GOT slot lands
  on the callee the probe symbol names. The two `std::panicking::panic_count::LOCAL_PANIC_COUNT` fields hold
  `fs:-1120` / `fs:-1112`. The `WORKER_THREAD_STATE` field is a `R_X86_64_GOTTPOFF` in the object
  (`mov 0(%rip),%rcx`), rewritten by the linker to `mov $imm32,%rcx`; it is recorded with the named relaxation
  `gottpoff-ie-le`, which tools/byte_progress.compare checks byte by byte.

## Harness

[harness/](harness/) is the bin crate of RE-002-i11389-p20-rayon-into-result plus `run2` (rayon-core 1.12.1,
tikv-jemallocator 0.6.0; ThinLTO, overflow checks, default 16 codegen units). `run2` calls
`pool.install(move || s.u.flag)` from the main thread, with `#[repr(C)] S { pad: [u64; 0x8a], u: &'static U }` and
`#[repr(C)] U { pad: [u8; 0xb9a], flag: bool }`. S and U only reproduce the two field offsets read by the node:
they are layout stand-ins (inference), not the node types. Negative control (scratch build, not in offline.log):
without `move`, Rust 2021 captures `&s.u.flag` precisely and the body is 365 bytes (`and $1,%bpl`), so it does
not fit.

## Reproduce

    P=research/work-items/RE-002-i11389-p20-rayon-execute-bool
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/data.py

offline.log is the full run: two independent builds (A, B) for `--generate`, the plain recheck, a third clean
build (C) for `--rebuild`, then `data.py`. The registry row (`research/byte-windows/dep-p20-rayon-execute-bool.json`)
stores the unlinked harness body; its relocation fields hold zeros, not values copied from #115.
