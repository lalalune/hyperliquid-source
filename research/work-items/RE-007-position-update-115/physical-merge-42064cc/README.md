# RE-007 #3916 risk | Preserve physical position storage through both passes

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 61c80f407ad153fc9a322097041ff38a1f0444ed exposed a logical map
after promotion. The new PositionRing::combine_physical in
src/node115-position-transition/src/physical.rs composes shared removal
and arithmetic, ring insertion, bulk conversion and growing tree insertion.
It preserves the old logical API and supplies a rebased image on promotion.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/physical-merge-42064cc/replay.sh`.
[Offline log](offline.log) includes tools, flags via script, input hashes,
FDEs, raw caller bytes and first differences. No new dependencies.
Static analysis and synthetic Rust only. The probe compiles the selected
modules directly after both locked Cargo profiles test the crate.

## Evidence

ELF text VA minus 4096 gives file offset. In 0x4205f50 the residual
iterator at 0x42062fa stages a 64-byte row. Call 0x42064cc takes
destination, unsigned key and row into 0x3cd9410. The missed lookup
at length 64 in 0x3cd25c0 calls 0x388e7c0 before lookup resumes at
0x3cd286e. The original incoming row is still required. 0x3cd9494
calls 0x3708e80 which enters 0x34f7150 on a populated tree and
increments physical length at 0x3708f6c. The caller tests signed size
for nonzero at 0x42064d1 and stores a saturated increment at +32.
Thus zero inserts still affect length at +24. Negative sizes count too.

compare.py extends residual-promotion-3cd2731's decoded caller with
the tree-bulk-3577680 and tree-cascade-34f7630 operand traces. See
their offline logs for helper bytes. It assumes sorted materialization,
models earlier ring inserts by unsigned order, and uses consecutive
zero-filled allocations, offset pointers and modeled copies. The
independent Rust path uses actual ring shifts. Inputs have disjoint
keys, live tags 0/1, wrapped heads, four initial counts, lengths through
64 and keys before, between and after destination keys. A separate
Rust test closes a shared row before crossing the threshold.

## Results and limitations

Change types: non-ui
Test results: 33 tests per dev and release profile. Each probe matches
192 full images including inactive slots, 1867216 bytes without masks,
5056 promoted inserts, 816 leaf and 53 internal splits.
Proof of change: omitting the new module loses the caller method.
Counting only positive sizes corrupts +32. Skipping the converting
miss corrupts +24. Both mutations are detected by the same comparison.
Only final images are compared. Shared arithmetic is covered by prior
packets and the integration test, outside this disjoint differential.
No compiled placement or progress gate requested. Next resolve tree
input traversal and removal when a merge starts already promoted.
