# RE-007 #3916 risk | What happens after the first end marker in position collection?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2d8f0b6cfa8d79142705eb067cb78b8dcb22eef9 used the full iterator
length for both live rows and capacity. Independent MIT Rust in
src/node115-position-transition/src/physical.rs now shares
PositionRing::collect_tree across both demotion paths.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/collect-prefix-3db0ea0/replay.sh`.
offline.log records versions, source and input hashes, FDEs, full collector
disassembly, caller regressions and results. Only static reading and synthetic
Rust execution. No new dependency.

## Evidence

ELF .text file offset is VA minus 4096. Calls 0x3ce5ee9 (removal) and
0x3cd2689 (writeback) enter [0x3db0ea0,0x3db1191). The iterator's
remaining count at +64 determines the 72-byte allocation stride and
capacity, with a zero-size pointer of 8. Above 0x1c71c71c71c71c7
the allocation error path is taken. At 0x3db0fb6 the forward helper
delivers a node and slot. The key comes from node+712+8*slot, the tag
and payload from node+64*slot. The comparison at 0x3db1017 skips the
entire record on tag 2 and goes directly to the length store at
0x3db1064. The second next loop at 0x3db1086 consumes the tail.
At 0x3db1093 the result contains capacity, pointer and live count.
The wrappers set head zero. The marker is a synthetic branch input.
Its occurrence inside a valid live position map remains unproven.

## Implementation and comparison

Change types: non-ui
Proof of change: compare.py propagates decoded successful instructions
from 0x3db0eb0 through 0x3db10a4, using a synthetic allocation and
nested decoded cursor calls with distinct stack space. Compare capacity,
head, live count, all live bytes and ordered releases without masks.
The model initializes spare slots for Rust safety. Their contents and
native addresses are excluded. The input length bound is a local guard
for disjoint images. Source validation continues to require live tags.
Test results: per build 254 inputs, 5204 live rows, 1395 releases,
403104 bytes. All marker positions and exhaustion at selected lengths
through 64 plus sampled offsets at 129 and 257. Rejected changed length,
capacity, tail release and tag. Each case rejects a forged maximum count.
The prior live-length behavior diverges at output byte 56. Caller
regression uses the adjacent writeback packet.
Runtime logs: offline.log.

## Results and limitations

No allocator implementation, failure or unwind equivalence, placement
or gate claimed. Next trace the collector cleanup at 0x3db10de and
following against the saved cursor and partial vector state.
