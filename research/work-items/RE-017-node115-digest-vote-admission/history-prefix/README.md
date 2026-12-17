# RE-009 #3923 ABCI history inspection at vote-loop exit

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 4e73b1e99ee57e24ce678b9229f5235771720b5e.

## Evidence

Change types: non-ui
Test results: Run from repository root with
`bash research/work-items/RE-017-node115-digest-vote-admission/history-prefix/check.sh`.
Both locked offline Cargo modes and Clippy passed. 11 rejected mutations
cover guard polarity, limit, take count, stride, direct and indirect calls.
Runtime logs: offline.log includes versions, ELF VAs, bytes and FDEs,
decoded relocation destinations, dependency hashes, two optimized builds
and the test output with checkout prefix removed. Only Rust reconstructions
and synthetic fixtures execute.
Proof of change: the previous selection model ended at the last key.
history.rs exposes the subsequent borrowed height prefix for inspection.
The test supplies updated tracker state, including a denied and an admitted
vote at the boundary. Separate fixtures cover a tree and split deques,
pointer identity, exhaustion and counts around 1100 and 2200.

## Static observations

At 0x28b300d the height container is tracker+24. On exhaustion at
0x28b30ce the branch to 0x28b44b8 loads its length from tracker+48.
SETNS and unsigned doubled count below 0x899 jointly skip collection for
lengths 0 through 1100. The verifier also checks signed and wrapping edges
among 2207 counts. This is independent of the 2200 per-voter limit.
The tree sentinel selects root and depth, otherwise the caller splits
the ring at capacity and scales endpoints by 5 times 16. Stack+0xa0
receives the iterator with take budget 10 at +0x48.

0x2376960..0x2376ca2 decrements the budget before each attempt. Flat
iteration swaps exhausted spans and advances by 80. Tree calls at
0x23769c4 and 0x2376b93 share the same next routine as 0x28b3628
in the parent admission packet. Stores at 0x2376aa0 and 0x2376b10
retain addresses at eight-byte stride. On normal return 0x28b45e2
checks capacity, scales by eight and calls through 0x64df4a0 with
zero flags. The destination is jemalloc sdallocx. No height deletion
or reference consumption appears in this tail. A borrowed prefix in
iteration order is the inferred meaning. Its Rust exposure is for
testing, outside the native result. No logging intent inferred.

## Comparison and limits

The verifier resolves all three relevant RELATIVE slots and rechecks
five complete previously registered compiled bodies against the ELF
(malloc, handle_error, sdallocx, tree next, RawVec reserve). These are
existing dependencies, with no new byte credit. Unwind resume and
transitive helper closure are open.

Controller candidate for extent-mismatch only, rust-alloc specialization
with custom height iterator, 0x2376960..0x2376ca2. The comparison shim
build.rs instantiates the generic collector with nine opaque value words.
collector.hex is the raw rustc function section at offset zero, 803 bytes
versus 834 target. The two builds agree. The object retains an allocator
shim and GOT references to tree_next where the target calls directly.
No masks, aligned comparison, equality or gate claim. Next compare
the collector under a linked build with the target allocator and direct
tree iterator calls. History eviction outside this path remains separate.

On this base make verify reported a pre-existing digest mismatch in
src/node115-risk-candidate-scan/lib.rs (725bc7b4 versus 6792013e in
RE-012-position-integer-115/candidate). No changes to that path.
