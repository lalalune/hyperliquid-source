# RE-012 #3927 — mode-2 fresh, stale and missing checkpoint handoff

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d1b09d512de82ed81f160006aa35a02b18ad263. MIT Rust in
src/hl-node/src/cli.rs and tests/nonvalidator_startup.rs.

## Evidence

Proof of change: before.log records the missing select_checkpoint API.
The prior caller stopped after status resolution and required a restored
state. Continue the result into the next poll input or local chain guard.
All addresses are ELF VAs in hex. See trace.log for FDE hashes, bytes
and operands. Assume normally returning helpers and a stable config.

Reuse the producer from RE-012-node115-gossip-join-roots including
fourth-arm. H is 1 shifted left 63. The missing edges form H+3 at
2add160..175. Queried and immediate fresh produce H+1. Stale carries
a nonnegative vector length. The mode-2 caller checks H+4 for pending
at 2af47ac before copying the result to frame+58. R15 points there
at 2af4882. The signed-offset table 606f48 with lengths 4588a0 names
the variants. 2af49a0 normalizes nonnegative lengths to index 2 and
negative words via XOR H. Unsigned index minus two below two admits
exactly stale and missing. Network upgrade needs validator IPs and
cannot arise with the selected config (../checkpoint-admission).

2af49c9 reloads the config through the saved address of frame+40.
The inner base is +18 or +20 after acquiring the read lock. At
2af4b41 the length from inner+20 scales by four and the source at
inner+18 reaches memcpy. The vector lands at frame+a0..b7. Other fields
include inner+40..42 and the collection copied via 2468e10. The pointer
to frame+90 reaches frame+130 through the low lane at 2af4cd1. Child
2ad7140 at frame+f8 loads this pointer from +38 in state zero, then
passes exactly the copied IPv4 span to 2360050. The status map never
supplies this span. The Rust handoff owns a logical GossipConfigInner
snapshot. Locking, allocation details and helper internals are excluded.

Fresh skips that child via 2af4a67, retaining the middle result word
from +60. 2af523f reads its +b9a (chain attribution also supported by
RE-012-node115-gossip-joined-digest). Both config layouts compare
inner+42 against this byte. A mismatch reaches 2af5db8 with Location
node/src/nv_stream.rs:137:13. NodeError::Chain represents this assertion
offline. No exact error ABI, diagnostic wording or panic claim.

## Reproduce

From repository root with tool versions and build inputs in tests.log.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    python3 -B research/work-items/RE-012-node115-gossip-join-roots/trace.py
    python3 -B "$p/checkpoint-handoff/trace.py" | diff - "$p/checkpoint-handoff/trace.log"
    bash "$p/checkpoint-admission/replay.sh"

## Results and limitations

Offline runtime logs and test results: tests.log (filtered). Two locked
debug builds, 22 tests each including fixed and override handoffs.
The 717-row check per build covers the preceding checkpoint decision.
Static arithmetic checks seven tag inputs and four chain comparisons.
All four condition inversions change results. The inverted CMOV can
produce an out-of-table index, recorded as invalid. No captured execution,
normalization, compiled window registration or acceptance gate. Missing
is injected after restore classification. No concurrent reload or live
catch-up. Next trace how 2ad7790 consumes the initial IPv4 queue.
