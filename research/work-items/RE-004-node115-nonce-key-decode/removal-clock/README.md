# RE-010 #3914 · Pending removal clock in both AgentTracker forms

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 808adb3d8080e6ccd7d49ae705f64875ffcab95b.
Run from repository root with the pinned ELF and offline local crates.

    bash research/work-items/RE-004-node115-nonce-key-decode/removal-clock/replay.sh
    bash research/work-items/RE-004-node115-nonce-key-decode/pending-map/replay.sh

## Static observations and inference

offline.log records versions, hashes, six readelf FDEs, selected Capstone
bytes and the complete visitor (ELF VA, text offset VA minus 4096).
The pending pair calls at 0x1e3e113. Its visitor 0x26f99a0..0x26f9afe
uses exactly the RE-009-node115-json-time-format-items range and parser
at 0x1620be0. That packet's independent relocation and item checks run
again here. Both pointer presence and empty remainder are necessary.
0x26f9aa4 calls slot 0x64e1260 with EDX zero. Its relative relocation
selects 0x1627e60. A zero date word rejects the value. Success moves
the first eight bytes to +4 and the last four to +12 with tag zero.
Failure goes through 0x2e321a0 with parser error, trailing input code 5
or constructor error and sets tag one.

This supports sharing the local checkpoint clock text parser in the
tuple feature. Previously callers invented all three words. read_tracker
now retains signed packed dates and leap fractions through set insertion.
check.py uses the 400 flag bytes at rodata VA/file offset 0x46be3b
and the ordinal and clock rules in RE-012-date-time-display-115
(ordinal-stamp, civil-stamp and parsed-stamp). It constructs expected
words independently of the Rust CE-day implementation.

## Results and limits

29,342 complete parent cases agreed, covering every year residue, month
edges, range limits, escaped T, duplicate instants, suffix rejection
and nonempty nonces. A shifted flag index, missing leap bias and accepting
trailing text disagree in 19,392, 19,392 and 12 cases. The prior map
replay retained 10,748 agreements and the original verification.json
replayed exactly before the live Cargo hashes changed. Historical logs
remain unchanged. Both build profiles passed 23 tests.

Only reconstructed Rust executes. The oracle is static. No masks, native
execution, compiled byte comparison, placement or gate requested.
Invalid UTF-8 is rejected defensively. Full parser language equivalence,
native error allocation and sibling readers remain open. Next trace
agent_to_user through 0x1e30f40.
