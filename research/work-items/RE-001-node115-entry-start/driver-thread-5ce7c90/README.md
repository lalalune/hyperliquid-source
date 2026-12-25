# RE-001 #3929 · Which release survives a thread teardown failure?

Foundation / node-runtime on Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4b799a2d9ae60f34a4a9b5e4841c3b587f10a639.

## Reproduce from repository root

```sh
d=research/work-items/RE-001-node115-entry-start/driver-thread-5ce7c90
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/thread.log && cmp "$d/offline.txt" work/thread.log
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU readelf 2.42,
rustc 1.95.0. Replays the sibling scheduler-owner-5ce86d0 comparison
and checks its complete log. Two identical optimized edition 2021 cdylib
object builds and a rustc --edition=2021 --test build. No Cargo dependencies.
Only synthetic tests run. Native detach and reference finalizers are stubs
in tests. offline.txt contains the object hash, bytes, disassembly and tables.

## Findings

The prior scheduler comparison stopped at +568 via 0x64e17e0.
The destination FDE [0x5ce8b70,0x5ce8d9f) uses allocation+160 for
the optional thread. If +152 finalization unwinds, the landing at
0x5ce8cbe jumps to 0x5ce8d07. The call at 0x5ce8d0e passes that same
thread slot to [0x5ce7c90,0x5ce7d06). Both paths use pthread_detach
through GLOB_DAT 0x64dfe50 on +176, ignore its result and release
+160 then +168. The first null skips the entire group. A first finalizer
exception still releases the second via 0x5ce7cde (inline 0x5ce8c99).
During this cleanup a second exception reaches panic_in_cleanup.

thread.rs models the observed pair with a Drop implementation and owned
packet field. Assumes initialized nonzero live counts for present handles.
Seven cases cover absence, shared and final counts, ignored detach failure
and unwind. Raw 100/118, placed 118/118 after six observed layout bindings,
zero masks, 118 single-bit corruptions rejected. LSDA 28/28.
The existing w2-thinlto JoinHandle identification supports the names.
No new registration or gate requested. The finalizer bodies, runtime
scheduler state and whole ELF remain outside this comparison.
Next compare all eight unwind entries of the enclosing driver allocation.
