# Withdrawal result payload

Previously only the tag was modeled. take_result projects defined
qwords after flat selection on either side. The wrapped fixture poisons
the selected slot's inline bytes, changes the search key for a miss,
repeats removal and checks the nonempty stop.

## Observed and inferred

Building on withdrawal-selection, success stores zero at saved result
+8 and +24 and one at +0. Both normal copy-outs move two 16-byte blocks.
Replay checks explicit rsp-relative writes for overlap after saving the
tag through the copy-out. No value is assigned here to +16. Early absence
writes only a zero tag. The other zero-tag returns also leave all payload
words unspecified in Rust because the caller skips them.

At 0x44d7e54 and 0x44d7ea4 the caller tests the tag and passes result+8
to 0x3935fe0 on success. Its sole payload load on this path reads zero,
branching to the epilogue at 0x39361ab. Replay checks 50 instructions
with a last-byte bit flip per site. This is a focused static check, assuming
normal helper returns and no aliasing of saved results. Nonzero roots,
unwind, trees and allocator semantics remain open. Next compare the two
flat ring cleanup helpers reached before copy-out.

## Reproduce

RE-005 #3917 bridge, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base a90e67f14f5344dafe81d7c7480fdc877262b81f. From repository root using src/bridge/Cargo.lock

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-payload/replay.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-payload && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed. See offline.log for tools, FDEs, VA bytes (.text offset VA minus 4096) and negative controls.
- Runtime logs: Static disassembly and offline Rust tests only. No captured execution.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/withdrawal_selection.rs. No compiled Rust comparison, registration or gate claim.

Initial shared checks at c18dfc60582beca86f423e33bbfb420331df32db failed on the existing
src/node115-risk-candidate-scan/lib.rs digest and stale README.md catalogue.
