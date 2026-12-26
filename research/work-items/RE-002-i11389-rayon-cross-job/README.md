# RE-002 #11389 · A Rayon collection job sent across thread pools

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. One new foundation /
vendored-crates window under #3929, ELF VAs `[0x565c3f0,0x565c5ce)`.

## Evidence

The [previous install study](../RE-002-i11389-p20-install-collect/)
identified a non-worker `LockLatch` job at `0x565dc10`. The
[par_extend study](../RE-002-node115-rayon-par-extend/) found another
caller at `0x565c468`. The 478-byte function containing that call is
the cross-registry `SpinLatch` job. Only this function receives credit.

* In `0x59e9610`, the stores at `0x59e9652..0x59e9661` set the cross
  flag and two captured pointers. The LEA at `0x59e9670` supplies
  `0x565c3f0`, followed by a pointer to the job at RSP+8 and a call
  to `0x5bbfe20`. The captures are at job offsets 32 and 40.
* The worker assertion points at `src/registry.rs` line 546 column 17,
  inside `in_worker_cross`. The non-worker branch uses line 521.
  The consumed closure's unwrap location is `src/job.rs` line 119
  column 46. The Rust object's file suffixes, coordinates and assertion
  text agree with the linked data. Build directory prefixes differ.
* The call to `0x3d9ce60` takes an empty vector and a map iterator.
  The job drops the old result via `0x5620c90` and stores three vector
  words and the borrowed reference. On the cross-pool path the code
  holds the registry alive, exchanges the latch state for 3, and calls
  `0x5bc0de0` when the old state was 2. Unwinding this wake at +224
  selects the release path at +309. The replay compares all nine
  LSDA entries, filters, personality, CIE and CFA.

## Placement

The Linux x86-64 build uses the repository's Rayon 1.10.0 and
rayon-core 1.12.1 sources. `job.rs` retains the two borrowed
inputs through a move closure. Removing `move` introduces another
indirection and gives 481 bytes. The mapped operation, source element
type and nested vector payload are layout models. The inner vector
shape follows [the collector](../RE-002-i3912-rayon-collect/). No
claim is made about the original application computation, linked
helper implementations or runtime scheduling.

The complete compiler symbol matches 409/478 bytes raw. There are
20 four-byte RELA fields. For the worker TLS load at +38 the x86-64
initial-exec to local-exec relaxation takes `48 8b 0d` to `48 c7 c1`
and binds the displacement to -0x488. The getter at `0x5bbd780`
provides this offset independently. The panic cleanup has two TPOFF32
fields at +430 and +438 with base -0x460 and addends 0 and 8, also
present in the non-worker job. The remaining PC-relative bindings use
the symbol or GOT base plus addend minus field VA. The repository
comparator checks 395/395 fixed bytes. Placement from the compiled
symbol gives 478/478. Every binding is listed in records.json.

## Reproduction

Run from the repository root with Python 3. The clean build requires
Cargo and rustc 1.95.0 with the x86_64-unknown-linux-gnu standard library.

```sh
d=research/work-items/RE-002-i11389-rayon-cross-job
python3 "$d/replay.py" | diff -u "$d/offline.log" -
python3 "$d/replay.py" --rebuild | diff -u "$d/offline.log" -
python3 -m unittest discover -s tests -p test_rayon_cross_job_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The build runs offline with locked path dependencies in fresh temporary
directories. The verifier requires two independent builds to agree,
then compiles the borrowed control. Symbol labels omit build-specific
hashes and anonymous section IDs. `--rebuild --write` regenerates
placed.bin and records.json. No captured code or compiled job runs.
