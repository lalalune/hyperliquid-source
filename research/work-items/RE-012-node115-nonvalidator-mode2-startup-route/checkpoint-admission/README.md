# RE-012 #3927 — mode 2 from selected gossip config to local checkpoint admission

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base b818f97961e9a32a149684bc70610a0c64dd05db. MIT Rust in
src/hl-node/src/cli.rs and tests/nonvalidator_startup.rs.

## Evidence

Proof of change: before.log shows the missing continuation. Previously
bind_and_resolve returned roots and stopped. check_checkpoint now passes
fixed or current override roots through LocalAbciCheckpoint::prepare
and LocalStatusPlan::resolve on the successfully restored path.

ELF VA and FDE hashes in trace.log. Continue ../listener-to-roots:
2af46b4 passes stack+330 as the result buffer. On tag 44 hex, +338
supplies the word stored at frame+40. Adding 16 gives the value stored
at +110, or +80 relative to the child at +90. Child state byte +f8a
is zero. The signed table at 603fc4 selects 2adce92. The saved pointer
at +88 is nonzero for a valid configuration. Thus 2addc76 skips the
validator edge. Deadline equality falls through to immediate local,
while an older deadline reads this same pointer before 2323340.
The initial absence of explicit roots does not select validator IPs.

## Reproduce

From repository root with tools and source hashes in tests.log, use fresh
target dirs or ensure the newest debug rlibs are those built here.

    q=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/checkpoint-admission
    python3 -B "$q/trace.py" | diff - "$q/trace.log"
    bash "$q/replay.sh"

## Results and limitations

Test results and offline runtime logs: tests.log (filtered). Two locked
debug builds, 20 tests each. caller.rs checks all 717 root-present rows
from RE-012-node115-local-status-round against the Rust continuation.
The histogram covers the full producer set including validator rows
which the caller skips. Separate CLI fixtures cover bind through retry,
frozen and ordinary time boundaries, file removal and interrupted wait.
Ten omitted transfers change the static projection. Initial control
development exposed undefined accumulator handling and stale RAX across
dispatch. The replay uses a missing-value sentinel and actual jump target.
Assume normal calls, valid materialized checkpoint and elapsed time.
No sockets, native target execution, byte comparison, masks or gate.
Next bind ready and absent restore results to the caller's catch-up branch.
