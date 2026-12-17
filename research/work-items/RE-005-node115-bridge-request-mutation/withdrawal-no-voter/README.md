# RE-005 #3917 bridge selected withdrawal trees

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 29f451948efe466de072b967c37ce82cda39d7c6. From repository root with rustc and Cargo 1.95.0

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-no-voter
python3 "$d/replay.py" > /tmp/selected.log && cmp /tmp/selected.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/state.rs previously stopped at Tree for all matching second trees. It now propagates the empty result to payload construction and ordered cleanup or records a distinct NoVoter stop.
- Test results: src/bridge/tests/withdrawal_selection.rs checks removal, defined lanes and callbacks. All 24 integration cases passed in both locked offline profiles including six new traces per profile. Replay rejects 35 one-bit instruction changes beyond sibling withdrawal-selection checks.
- Runtime logs: offline.log retains static FDE listings and Rust results. No captured process executed. Input hashes at this revision are in inputs.txt.

## Observations and inference

See withdrawal-selection for full wrapper bytes and enclosing call sites.
After a hit in a flat collection, 0x368a155 and 0x3689abf load the
second root from slot+72. The iterator's remaining word at +64 receives
zero when root is null and otherwise slot+88. Both next functions have
one return, zero on exhaustion. Thus null ignores stale length, and
allocated empty reaches the same selection as flat empty. Only the
latter tree has a node to release.

For valid positive length the leftmost handle advances via 0x35c1c20
or 0x35c1cf0, then both call 0x34affe0 with no normal continuation.
This FDE selects 71 bytes at rodata VA 0x797d20 and calls through
0x64e1f18. The diagnostic identifies the uninhabited NoVoter type.
The Rust stop models this boundary before wrapper cleanup. A synthetic
populated image is a negative control, with no claim of reachability
from a valid request. Invalid node memory, unwind effects and enclosing
tree searches are excluded. No byte masks, compiled match or gate claimed.
Next compare the shared diagnostic with independently generated Rust.
