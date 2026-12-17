# RE-009 #3923 · Existing flat voter slot in the ABCI digest handoff

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c03735e278e53d954361ab5686127631f058399. Component abci.
This extends the parent RE-017 admission evidence after its existing-candidate
branch. RE-010-node115-digest-tracker already observed logical replacement.
The prior admission crate had only sets. The new support.rs exposes the physical
hit update and displaced value without changing admission or its consumers.

## Evidence

Change types: non-ui
Test results: From repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/flat-support-replacement/check.sh`.
See offline.log for versions, debug and optimized locked offline Cargo tests,
Clippy and independent rustc -O comparison. Same dependency-free Cargo.lock.
Runtime logs: offline.log records the static VA spans, bytes and Rust results.
Only reconstructed Rust executes. Checkout prefixes removed.
Proof of change: 20,226 full-buffer and displaced-value comparisons passed.
Five independent mutations of scaling, tail stores and wrap condition failed.
The Rust test also rejects invalid geometry and stale keys without mutation.

ELF VAs and FDEs are recorded by verify.py. At 0x28b40cc..0x28b416b the
20-byte route passes candidate+32 to 0x2dc0820, the 32-byte route passes
candidate+0 to 0x2dc0df0. Both reload the same value pointer. Reuse the
parent's zero-hit contract for 0x24c98a0 and 0x24cbcb0. On equality the
nonzero-and-count-at-least-64 promotion predicate fails even at capacity.
0x2dc0b01 and 0x2dc10d2 check unsigned rank against count, add head,
subtract capacity once on carry past the ring end (including equality),
then address base + physical index times stride + value offset.

| Key bytes | Stride | Offset | Copy VA, exclusive end |
|---|---|---|---|
|20|96|24|0x2dc0c84..0x2dc0cdb|
|32|104|32|0x2dc1234..0x2dc128b|

The checker follows register origins through the four vector moves and
tail qword each way. Old bytes go to result+8 and incoming bytes to the
slot. Result tag 1 is stored at +0. The differential uses the decoded
layouts and modulo indexing across all head/rank pairs of eight ring sizes.
These are synthetic valid hit positions with unrelated bytes as guards.
The 72-byte copy extent does not establish the semantic width of a signature.
Safe rejection of malformed input and rechecking the key are adapter choices.

No compiled identity, masks, window registration or gate requested. This
bounded static comparison excludes vacant insertion, allocator paths,
selection effects and helper closure. Next trace the tree equality paths
that join these same copies.
