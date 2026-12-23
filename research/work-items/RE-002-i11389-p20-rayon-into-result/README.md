# RE-002 · rayon-core StackJob::into_result for the in_worker_cold job (issue 11389, part p20)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **one new window, relocation-qualified match**; one more extent reproduced by the same build but already
registered.

| #115 FDE | bytes | raw equal | equal outside relocation fields | only caller | window |
| --- | ---: | ---: | --- | --- | --- |
| `0x5448770..0x54488a9` | 313 | 267 | all (13 fields) | `0x4f0d7e6` (in a `LocalKey::with` instance) | new: `node115-i11389-p20-rayon-into-result-5448770` |
| `0x5448ea0..0x5448fd5` | 309 | 262 | all (13 fields) | `0x59eaf43` | already registered: `node115-deps-wave-install-5448ea0` (evidence only) |

Both are `rayon_core::job::StackJob<L, F, R>::into_result` (rayon-core 1.12.1, the version the node panic
locations fit; RE-002-node115-data-objects/versions.tsv). Upstream generic code: component `foundation`,
dependency `vendored-crates`, as the already registered twin. Not first-party credit.

## Observations (from #115 bytes, in offline.log)

- The JobResult tag sits in the first word of the result at job+0x60: values up to 2^63 are `Ok`, 2^63+1 is `None`
  and 2^63+2 is `Panic`, so the first field of R already uses 2^63 as its own niche (an `Option<Vec<_>>`-like
  field). `Ok` copies three words from job+0x60 and 16 bytes from job+0x78 to the output.
- `None` calls `core::panicking::panic` with the message at `0x928c8c` ("internal error: entered unreachable code",
  40 bytes) and the Location at `0x64a8868`: `z_vendor/rayon-core/src/job.rs` line 230 column 32, which is
  `JobResult::None => unreachable!()` in rayon-core 1.12.1 (the line is the same in 1.13.0). `Panic` calls
  `rayon_core::unwind::resume_unwinding` through GOT slot `0x64e6ca0` (registered `node115-rayon-5bbebc0`).
- Then the unused closure is dropped: when its first word is not the `Vec` capacity niche, every 24-byte element is
  dropped by `0x5b0c670` (registered `node115-fp-abci-batch-input-vector-drop-5b0c670`, component abci) and the
  buffer freed with `_rjem_sdallocx`; the landing pads call `drop_in_place::<Option<Vec<T>>>` `0x5640540`
  (registered `node115-i3919-abci-rayon-job-vec-drop-5640540`), `_Unwind_Resume` and `panic_in_cleanup`.
- The census prints where every relocation field of #115 points (offline.log): every direct call and GOT slot
  lands on the callee the probe symbol names.

## Harness

[harness/](harness/) is a bin crate (rayon-core 1.12.1, tikv-jemallocator 0.6.0; ThinLTO, overflow checks, default 16
codegen units). `run` calls `ThreadPool::install` from the main thread, so rayon takes `Registry::in_worker_cold`,
whose `LOCK_LATCH.with` closure ends with `job.into_result()`. The closure owns `Vec<T24>` (`T24([u64; 3])` with an
`inline(never)` Drop that may panic) and an `[u64; 8]`; R is `(Option<Vec<u64>>, [u64; 2])`. These are layout
stand-ins: inference only, not the node types. Negative control (scratch build, not in offline.log): with R =
`(Vec<u64>, [u64; 2])` the body is also 313 bytes but computes the tag from a 2^63 niche (xor / test / cmovs instead
of lea / dec / cmp / cmova) and does not qualify.

## Reproduce

    P=research/work-items/RE-002-i11389-p20-rayon-into-result
    A=$(sh $P/build.sh "$(mktemp -d)")
    python3 $P/census.py --rebuild "$A"
    python3 $P/data.py

offline.log is the full run: two independent builds (A, B) for `--generate`, a third clean build (C) for
`--rebuild`, then `data.py`. The registry row (`research/byte-windows/dep-p20-rayon-into-result.json`) stores the
unlinked harness body; its relocation fields hold zeros, not values copied from #115.
