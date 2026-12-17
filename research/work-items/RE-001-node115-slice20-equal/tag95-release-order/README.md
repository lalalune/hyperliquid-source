# RE-010 #3914 — Which right nodes does native retain_match release?

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 666be3a3a3be496d606fe64c8ebf3d28ee5896a0.

## Evidence

Change types: non-ui

Proof of change: Run from root
`bash research/work-items/RE-001-node115-slice20-equal/tag95-release-order/check.sh`.
Previously the native payload executable reported only the Option
discriminant. The projected image tests recorded release arguments,
but could not establish actual Rust release timing or node identity.
The new independent Rust observer measures both in the optimized
native caller. Only local Rust fixtures execute.

Runtime logs: offline.log includes tool versions, source and fixture
hashes, disassembly, FDEs and normalized native observations. Each
native row gives count, representation (0 contiguous, 1 tree, 2
wrapped), changed value index (count means equal, count+1 means
longer left), retention bit, immediate release count and pairs of
first key ordinal and allocation size in release order.

## Implementation and comparison

The static path reuses tag95-cleanup/replay.py from comparison through
0x5379d65, 0x53dbf24 and the loop at 0x53dc150 calling 0x51dcbd0.
Text offsets are VA minus 4096. See tag95-shared-return for the
187-byte destructor and tag95-drain for callee operands. Compare
every image also through the Rust compare_and_cleanup API, including
the unnormalized image offsets and third arguments.

The single-thread observer forwards allocation unchanged to System
and records deallocations without allocating. Before the call it
takes addresses via safe collection iterators. Afterward it compares
integer addresses only, verifying every key and value at node offsets
96+20j and 8+8j, and queue base against the physical start slice.
No pointer values are logged. Tree images with 48 and 342 ascending
keys assume six entries per node, independently checked by membership
and release traces. A match reaches 0x53786c0 with no releases.
Only the fixture then drops the retained payload. For that separate
phase the reference is a forced mismatch on the same right image.
It makes no prediction about when the real tracker drops a match.

Test results: Two optimized executables and both event streams agree.
All 75 decisions, 306 immediate releases and 78 separate fixture
releases agree. The 342-key case distinguishes the order of 57
releases, including a swap of equal-size leaves. Additional controls
detect premature destruction and changed queue capacity. The first
capacity control expanded a wrapped queue without extending storage
and hit the image bounds assertion. The retained control supplies
the extra slot and isolates cleanup via a selector mismatch.

No target allocator execution, original ABI claim, new body comparison,
mask, registration or gate. System reports allocation layouts, not
jemalloc flags. Next compare the successful handoff to 0x4d3bbe0
and determine which fields of the retained record are consumed.
