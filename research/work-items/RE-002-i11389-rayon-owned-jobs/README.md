# RE-002 #11389 · Owned Rayon jobs for two installation paths

Linux x86-64 node #115 at SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
Component `foundation`, dependency `vendored-crates`.

## Result

The [panic exit study](../RE-008-node115-panic-exit-paths/) identified
these two jobs, their builders and a common closure. The new evidence
compiles both complete StackJob::execute functions from one offline
probe. Only the two intervals below receive credit.

| ELF virtual addresses | Latch | Raw | Outside RELA and TLS relaxation | Placed |
| --- | --- | --- | --- | --- |
| [0x565dd80,0x565e01b) | LockLatch | 601/667 | 588/588 | 667/667 |
| [0x56696e0,0x56699fa) | SpinLatch | 720/794 | 703/703 | 794/794 |

* At `0x4f0d735` the non-worker builder loads the first address.
  It injects the job at `0x4f0d744`. This variant calls `0x565be80`.
* The cross-pool builder loads the second at `0x59eae99` and
  injects at `0x59eaea6`. This variant keeps the registry alive and
  can call the thread wake helper at `0x5bc0de0`.
* Both call the same non-inlined closure at `0x5443930`. The first
  LSDA rows cover +205 through +222 and +203 through +220 respectively.
  They select landing pads +570 and +697 with action 7. The replay
  checks all 8 and 10 call-site rows, raw LSDA, filters, type entries,
  personality, CIE, CFA and the function ranges.

## Layout constraints

The 88-byte capture starts with a vector of vectors and has 64 further
bytes. Its unwind cleanup calls `0x5639350`. The model follows the
[parallel collection study](../RE-002-i3912-rayon-collect/) for the
nested items. The optional 40-byte result places its last-owner field
at +32. It releases that field before the byte vector, including when
replacing an old result. A second shape using automatic Rust layout
moves this field by eight bytes. The cross-pool control still has 794
bytes, but differs at +293 and +303 in the two owner accesses.

The probe compiles optional and required results and two ways to
partition the first 16 opaque capture bytes. The required results give
the compiler other users of the same cleanup code. Both partitions
give identical unlinked bytes for the selected optional jobs. The
original argument split, payload types and application work remain
unknown. The probe uses external boundaries for that work and the
last-owner callback. No callee body is claimed.

## Placement

The 19 and 22 RELA fields are listed in records.json. Ordinary
PC-relative values use symbol or GOT slot plus addend minus field VA.
Each worker TLS access relaxes from `48 8b 05` to `48 c7 c0`, with
the initial-exec reference replaced by local-exec offset -0x488 from
the getter at `0x5bbd780`. Two TPOFF32 fields per function use -0x460
with addends 0 and 8, independently checked in the neighboring job
at `0x565dc10`. The repository comparator validates the relaxation.
The registry assertion text, source suffixes and location coordinates
also agree, including registry lines 521 and 546 and job line 119.

## Reproduction

Run from the repository root. The clean build uses Rust and Cargo
1.95.0, the x86_64-unknown-linux-gnu standard library, and locked
local Rayon 1.10.0 and rayon-core 1.12.1 sources.

```sh
d=research/work-items/RE-002-i11389-rayon-owned-jobs
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
python3 -B "$d/replay.py" --rebuild | diff -u "$d/offline.log" -
python3 -B -m unittest discover -s tests -p test_rayon_owned_jobs_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The default replay uses archived object records. The rebuild requires
two fresh compilations to agree, excluding build-specific Rust hashes
and anonymous data IDs. Use `--rebuild --write` to regenerate records.json
and placed.bin. No node or compiled job runs.
