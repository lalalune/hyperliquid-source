# RE-007 #3916 risk — full event vectors after queued removal

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base d7f58c8c2215e1b7b308dd6592a45928fc2de538. Change types: non-ui.

## Reproduce

Linux x86-64 from repository root with fresh output directories.
Only the optimized independent Rust probe executes natively. Versions,
source and binary digests are recorded in results.txt.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/event-growth
for i in a b; do bash "$q/replay.sh" work/event-grow-$i | diff - "$q/results.txt"; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: ../event-handoff assumed spare storage. Now
src/node115-oracle-nested-keys/src/event_vec.rs supplies the append
operation for dispatch_events. It projects the requested allocation
layout independently of host storage and retains the old contents on
failure. The host Vec contains only established event fields.

Runtime logs: results.txt includes visitor slices, relative slots,
complete growth FDE hex, boundary observations, sample failure headers,
old content SHA-256 and LF transcript hashes. All addresses are ELF VAs.
Caller and take xrefs are in ../queued-events.

Visitor calls | Slot | Growth FDE start | Stride
---|---|---|---
0x5a180c1, 0x5a18481 | 0x64e5a28 | 0x59630a0 | 696
0x5a187cb, 0x5a18abb | 0x64e4f88 | 0x5962310 | 712

Both paths request max(4, twice capacity) slots aligned to eight
through 0x5963650. The nonzero capacity path uses 0x64df588. The
empty path uses 0x64df480. Null reaches 0x64df498 with alignment and
requested size before the vector header changes. Layout overflow passes
zero as the first argument. The second argument is ignored for overflow.
Six separate synthetic headers probe the last successful doubled layout,
the next count and the largest valid old count per stride. The interpreter
stops before accessing any large allocation.

## Results and limitations

Test results: 40 cases per visitor, 1312 builders, 272 event allocation
attempts and 88 null stops. Capacities and initial lengths were (0,0),
(1,1), (3,3), (5,2), (13,1), with snapshot hits or skips, three queued
copies and null on attempt 1, 2, 3 or never. Each replay compares the
allocation sequence, capacity, length, active bytes of appended events,
builder inputs, both surviving maps and heap order. Reallocation moves
the prefix and poisons the old buffer. A failed request preserves all
old bytes and the header, including after earlier appends, while the
builder input has already been removed. Four stride mutations to 704
instead requested 4224 bytes for six slots and were rejected.

The allocator, status builders, memory primitives, marker drop and
terminal error routine are hooks. The callback models allocation success
or failure. No target allocator internals, unwind cleanup, tree paths,
inactive event fields, compiled identity, registration or gate claimed.
Next trace the spot builder at 0x5182640 to identify which live fields
actually contribute to the 120-byte status.

Both optimized runs matched, seven offline crate tests and make verify
passed. Replaying the previous packet with
`bash "$q/../event-handoff/replay.sh" work/handoff-repeat` (use the
canonical repository-relative path without .. for identical path text)
preserved all observations. Only the lib.rs digest and probe digest
changed. The current probe for that earlier packet hashes to
1c41e7117fe57746713f854f360c62be8b96f6f9d1d04d85a7967c90505e7cf7.
Use 0af356093e4ad4419493ca80ad1b614725c3b4ce for its historical build.
