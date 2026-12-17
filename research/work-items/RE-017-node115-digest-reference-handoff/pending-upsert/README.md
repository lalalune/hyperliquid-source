# RE-009 #3923 ABCI pending insertion through replay

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at b970c2ca648fd16c8733f29575d4285505383c24. Static analysis only.

## Evidence

Change types: non-ui
Proof of change: base.log records the absent upsert method with tests/upsert.rs
and cargo test --offline --locked --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test upsert.
before.log also retains a first test draft with the wrong sink field.
timer.rs now constructs, replaces and promotes pending entries and shares
the small-tree conversion with replay. The integration test follows a
replaced clock across promotion and demotion to the delayed sink row.
Runtime logs: offline.log retains versions, ELF VA bytes, component checks
and Cargo results with root path and trailing spaces stripped.
Test results: from repository root run
`bash research/work-items/RE-017-node115-digest-reference-handoff/pending-upsert/check.sh`.
69,498 cases, 16 added instruction mutations, 105 earlier two-pass
comparisons, 29 tests per profile and Clippy passed. The initial Python
oracle failed to bound the maximum key's insertion rank by count
(initial-oracle.log). The first make verify before digest refresh flagged
the changed timer.rs as expected.

## Mapping

The existing raw-map packets replayed in check.sh establish the producer
call at 0x5afa4cb, two-slice search, builder inputs and tree descent.
In 0x4dbe1e0 a tree below 32 converts before searching. A ring miss at
64 or above calls 0x515d620 and installs the sentinel at 0x4dbe526
before tree lookup. Equality returns all three previous words and
overwrites only 12 bytes. Vacancy returns date zero at 0x4dbe623.
Rust validates strictly increasing ring keys and canonical clocks first
and derives the insertion rank in that pass.

On a full ring 0x57ec739 and 0x57fe5db resolve through RELATIVE slots
0x64e5e50 and 0x64e6600. At 0x43bbf0d doubling followed by a comparison
with five selects at least four 24-byte slots. Added space therefore
covers either wrapped segment. For head H and old capacity N the branch
at 0x57fe61b moves the N-H prefix to the new end when N-H <= H,
otherwise the H suffix moves to offset N. Unwrapped storage stays put.
Then 0x57ec750 moves the insertion prefix on equal distances, including
the empty case. Inactive bytes and new padding are unspecified.

## Limits and controls

compare.rs uses an independent aligned alloc deque, binary search and
insert, comparing prior value, ordered keys, clocks and retained padding.
Python independently checks descriptor, head and count across all heads
at 13 lengths with full and spare capacity, every rank, hits and maximum
key. Invalid descriptors and dates have Rust rejection tests. Two rustc
-O object builds agree on the 286-byte locate wrapper. The complete
0x57f95d0 FDE is 284 bytes. Raw differing offsets and compiler hex are
in the JSON log line, no masks. Exploratory opt-level 2 and LLVM inline
threshold 10 emitted 278 and 296 bytes respectively. No credit requested
for this existing foundation search or insert. Tree balancing, move helper
internals and allocation success are assumptions. No runtime, full gate
or state-root claim. Next connect the producer's per-key retention split.
