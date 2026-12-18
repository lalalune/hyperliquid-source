# RE-001 #3906 · Periodic monitor behavior and cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The task table at `0x64012e8` pairs poll `0x15d5b00` with cancellation
`0x15e04b0`. The resume diagnostic points to `base/src/production.rs:125:61`.
[records.json](records.json) retains six FDEs, body digests, decoded exception
regions, instruction offsets, call traces and synthetic controls. These are
behavior observations. The [outer byte mismatch](../../RE-001-node115-foundation-periodic-monitor-outer-lsda/README.md)
is still open. No registration or progress change.

## Observations

* A fresh poll spawns a worker and detaches the handle. The monitor decrements
  the thread and packet references in that order. The nested wait at
  `0x15d5cb0` converts the stored f64 to 600 seconds, zero nanoseconds.
* Pending sets all three state bytes at +152, +144 and +136 to 3.
  Polling again resumes the timer directly. Ready releases the timer before
  spawning again, even for two immediate completions in one outer poll.
  Cancellation releases it only for the triple (3, 3, 3). A completed wait
  sets its two bytes to 1, so its release is not repeated by the outer poll.
* A failed spawn reaches the diagnostic at `0x15d5c58`. Landing pad
  `0x15d5c89` drops the error at `0x15be1a0`. An injected unwind at the
  spawn call itself reaches `0x15d5c9c` directly. A second fault while
  dropping the error selects `0x15d5c96` and the panic-in-cleanup call.
* Timer construction, polling and release faults select different wait
  landing pads. The wait sets both inner bytes to 2. The caller reaches
  `0x15d5c76`, drops the poisoned wait, sets +152 to 2, resumes the original
  exception and rejects a subsequent poll. The timer is released exactly
  once after a poll fault. No initialized timer exists on construction failure.

## Reproduce

From the repository root with the pinned Rust 1.95.0 Linux x86-64 toolchain
and the verified artifact, run

```sh
p=research/work-items/RE-001-node115-foundation-periodic-monitor/behavior
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[check.sh](check.sh) builds the unmodified production and scheduled modules
at optimization levels 0 and 3. The supplied worker only signals a local
channel. Its synchronous clone marks the spawn attempt. Worker completion
counts are checked separately after cancellation. A separate test executable
links an EAGAIN stub for pthread_create. It must produce the Rust spawn panic
with OS code 11. No real disk check, timer sleep, network or captured code runs.
The [offline log](offline.log) pins the source hashes and shows both builds
agreeing with [all 17 event traces](native.log). Each trace starts with an
input script. A dash means cancel before polling. P and R supply pending
and ready. C, X and D inject construction, poll and release panics. S selects
the spawn error executable.

[verify.py](verify.py) uses the repository's static instruction interpreter.
It follows both polls and the four release routines, including the actual
floating-point conversion, jump tables, register and memory operations.
The script supplies thread creation results, detach, Tokio timer construction
and polling, slow releases, timer and I/O error disposal and panic endpoints.
Exception transitions use the matching LSDA call-site row and a synthetic
exception pointer. The interpreter restores the saved caller registers on
the nested resume. This models the unwinder boundary without testing CFI,
personality routines, actual scheduling or OS failure rates.

The 54 reference cases vary two runtime tags and three counts per owner,
including a value greater than 32 bits. The 125 cancellation triples and
six external fault injections include deliberately artificial states.
The [tests](../../../../tests/test_foundation_periodic_behavior_115.py)
also change the delay, invert a release branch, corrupt state guards,
redirect error cleanup and reorder events. None of those controls changes the
artifact. Only the 17 driver scripts are native differential results.

New code is MIT.
