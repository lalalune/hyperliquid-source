# RE-012 #3927 · When does a restart join spend cooperative budget?

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a77f3934684f9a49c868d37a40f675554ea96506.

## Reproduce

From project root run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-budget/replay.sh`
with Python assertions enabled. [Offline log](offline.log) includes input
and trace hashes, versions, VA disassembly, FDEs, relocations, LSDA and
test results. Only reconstructed Rust runs. The trace driver imports
src/node115-restart-delay/src/budget.rs directly and writes under work/.

## Evidence

The [worker reader](../restart-output/README.md) previously depended
on a supplied gate with no cooperative admission. At 0x2a913c4 the
restart child calls 0x2e4adb0..0x2e4aef7. Its initialized TLS path
reads bytes +68 and +69 relative to FS base minus 0x1130. A tag of
one and count zero bypass task access, forwarding the waker through
0x64e0520 (0x5cf3b90, catalogued Tokio defer) and returning pending.
A positive count decrements before dispatch through task table +24.
The unconstrained case skips decrement. After dispatch 0x2e4ae52
ANDs the saved tag with the poll tag. Only constrained pending restores
the original count. A ready error spends budget just like ready success.

FDE 0x50c5c0 in .eh_frame points to LSDA 0x289cb4. The reader's
call at 0x2e4ae4a unwinds to 0x2e4aed1. The saved pair at rsp+6
goes through 0x64e0528 to 0x5cf2ff0 (RestoreOnPending drop), which
checks the saved tag and restores both bytes if TLS remains available.
Defer at 0x2e4aead instead lands at 0x2e4aecc, skipping restoration.
Both paths reach 0x2de7030 for result cleanup.

## Implementation and results

poll_join uses explicit Cell state and a drop guard. Tests connect
Request::receive to Stage::read across deferral, pending and ready,
and cover nested budget changes, reader unwind and ready error.
15 crate tests pass per profile. For all byte counts and unconstrained,
each with both reader outcomes, dev and optimized builds give the same
514 rows against a static branch model using decoded displacement and
tag operands. Columns are initial count, requested pending, deferred,
count during read, final count and returned pending. 256 denotes
unconstrained and 257 denotes skipped. Reversing the decrement or
restore condition changes 510 rows each. Moving exhaustion to 1
changes four. No captured execution, masks, new window or gate.
Foundation already registers the poll and helpers. TLS initialization
and destruction, actual wake delivery and runtime races remain outside
this model. Next trace 0x5cdb250's readiness and waker replacement
decision for this task.
