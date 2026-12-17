# RE-008 #3926 timeout ring verification through signed rules

Consensus on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 472125a81cf8214b6eb4bc4cc2deb52fb80034d4. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/timeout-admission/check.sh`.
[Offline log](offline.log) records versions, input hashes, linked VA
bytes, both locked Cargo profiles, and intentionally failing corruption
tests. Only reconstructed Rust runs. Uses the prior rules-replay chain
including the [block rules packet](../../RE-008-node115-block-rules-and-tc-verify/README.md).
Temporary controls are under work/.

## Observations and inference

0x59d7010 hands the block+24 TC and its own temporary result to
[0x5960390,0x59608a8). Lookup through 0x64e64b0 and signer
collection at 0x4dffc40 share rsp. A first missing key writes
0x2c and 20 bytes covering the earlier provider pointer. Both error
branches forward 72 bytes. Empty and failed quorum store 8, bad rounds
store 11, each preserving the other 71 bytes of the caller buffer.
The maximum uses unsigned cmovbe. The round at +136 is exclusive.

The new result detail is the high QC destination. The first row seeds
r13. The iterator at rsp+80 moves to rsp at 0x59605b2. Its nine words
include the two spans, zero, first end, base and capacity minus adjusted
head. On exhausting a span 0x5960630 swaps spans, recording the exhausted
endpoint twice. A wrap causes a second swap. The high QC uses this same
rsp at 0x5960722. Failure forwards all nine words including unwritten
bytes. For base 4096, capacity four, two live rows, head one, the
pairs left after a tag-only rejection are (4096,4096),(4408,4408).
For head three they are (4512,4512),(4200,4200). Success instead
passes the outer destination to 0x564b510.

## Comparison and limits

Previously timeout was entirely injected. The caller crate's
src/timeout_verify.rs now connects TimeoutRow::from_ring, stake lookup,
membership, quorum and the high QC callback through replay_rules.
tests/timeout_verify.rs compares 33/33 complete results and call traces
in each profile across heads 1, 3 and 7. Includes empty, missing set,
two unknown keys, maximum mismatch, equality, unsigned maximum, exact
two-thirds stake, count failure, actual NestedScratch::admission behind
and empty-reference success, plus supplied reduction failure and success.
All 31 tests per profile passed. Swapped endpoints, accepting equal rounds
and reversed signer collection each failed. Earlier signed and nested
comparisons passed 2928/2928 and 2816/2816 per profile.

Initialized, valid snapshots only. Provider, state consistency, reduction
writes and scheduling, native ownership and tree iterator scratch remain
external. No masks, compiled comparison, registration or gate. Next trace
the tree iterator updates at 0x51354a0 for high QC rejection.
