# Ordered cleanup after nested withdrawal selection

Before, take_selected projected only the first search. take_with_cleanup
now repeats the flat search and reports normal release arguments through
an offline callback. The caller supplies valid physical slot images even
when an odd tag skips lookup. As in withdrawal-selection, sorted unique
logical keys and stable backing are assumed.

## Observations

The second searches at 0x368a327 and 0x3689d22 use copies of the removed
row. Misses join the odd-tag cleanup calls. Empty hits clear temporary
root and length and call 0x3935fe0 (see withdrawal-payload for its early
return). Both routes reach the same loop per side. The first span starts
at head and ends at min(capacity, head + length). Remaining elements
start at slot zero. Both loops pass slot +32 and advance by 96.

The complete loop FDEs 0x458cd30 and 0x4590880 agree on 258/258 bytes
outside nine disp32 fields (294 total each). Their unwind helpers
0x4533e50 and 0x4533ad0 agree on 100/100 outside four disp32 fields
(116 total each). Replay verifies all thirteen pairs of call destinations,
including distinct row callees. This compares target to target only.

At 0x452ef20 the first NEG tests signed overflow for the tree sentinel
and carry for nonzero capacity. Flat release uses capacity times 104.
The second field at +32 uses times 72 and a tail jump. In 0x452dd80
the first stride is 32 and the second non-tree branch goes straight
to the epilogue. Both wrappers finally scale nonzero backing capacity
by 96. All five indirect sites resolve through 0x64df4a0 to 0x635de30.
Release is inferred from usage. No allocator behavior is assumed.

## Limits and controls

33 last-byte bit flips rejected. Tests cover wrapped hit, skip, miss,
absent repeat, empty backing, unused slot exclusion, zero capacities
and a later tree stop preserving earlier calls. Nonempty selection
and trees remain model stops. No native frees, unwind simulation or
reachability claim. Next trace the tree drain at 0x3909ff0 and its
termination predicate. Shared verify passed on this base after sync.

## Reproduce

RE-005 #3917 bridge, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 4b5cf70b45d816c037f12897dc2823eba8bea020. From repository root using src/bridge/Cargo.lock

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-cleanup/replay.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-cleanup && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed. See offline.log for tools, FDEs, VA bytes (.text offset VA minus 4096) and negative controls.
- Runtime logs: Static disassembly and offline Rust tests only. No captured execution.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/withdrawal_selection.rs. No compiled Rust comparison, registration or gate claim.

Initial shared checks at c18dfc60582beca86f423e33bbfb420331df32db failed on the existing
src/node115-risk-candidate-scan/lib.rs digest and stale README.md catalogue.
