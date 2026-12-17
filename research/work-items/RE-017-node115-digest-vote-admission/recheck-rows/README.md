# RE-009 #3923 ABCI recheck to owned rows

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 82e4cbe56503f4a4172cc44dff650ed8de64eba8, static ELF VAs only.
Vote admission tracker.rs SHA-256
5f94a4a73f42d0f3fa32840a44ab2cb54d0e3b190892b19fe75931f78950c13a.

## Evidence

Change types: non-ui
Proof of change: before.log records cargo test --offline --locked
--manifest-path src/node115-digest-vote-admission/Cargo.toml --test recheck
on base with tests/recheck.rs added. Previously only the insertion path
selected. The new pass selects without a vote and returns owned snapshots.
Test results: run bash research/work-items/RE-017-node115-digest-vote-admission/recheck-rows/check.sh
from root. Both profiles passed 14 tests each, Clippy passed. Existing
509 and 455 byte placed search comparisons reproduced. Shared catalogue
check separately reported stale byte-coverage.json.
Runtime logs: offline.log contains versions, full decoded producer FDE,
caller bounds, prior gate checks, 13 new mutations rejected and Rust
results. Checkout prefix and trailing spaces removed.

## Observations and limits

0x5afa3d4 calls 0x5373e40. At 0x5374029 a zero selector bypasses the
height. Both inner exhaustion paths resume the outer loop. The failed
weighted branch at 0x53742bb and count branch at 0x537482f instead resume
the inner loop. Success clears the selector. The verifier tracks moves
from the candidate pointer into entry+33 and via staging to output+72.
It verifies all 104 bytes of the final append relative to staging, treating
the two prepared headers as opaque. Both reserve paths reach that append
and fall through to the next height, excluding any later winner there.

Tests cover all 256 success masks over two sets of four candidates times
four selector masks, including exact probe order, and five real support
gate cases including equality, signed zero and NaN. Mutating both maps
after selection leaves the returned data intact. Ordered valid maps,
materialized stable inputs to the two gates and successful deep copies
are assumptions. Physical helper internals, native tree shapes, failure
paths, provenance and reachability remain open. No compiled equivalence,
masks, registration or gate requested for the producer. Next connect
the complete batch to pending retention before replay.
