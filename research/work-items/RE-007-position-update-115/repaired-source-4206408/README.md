# RE-007 #3916 risk | Drain the repaired position source at 0x4206408

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 490427d3aa2579a1e0b9e2356687f1e608ad7198 rebuilt a logical
BTreeMap before the occupied pass. This change retains source offsets
through deletion, demotion and forward traversal in
src/node115-position-transition/src/{physical,tree,ring}.rs.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/repaired-source-4206408/replay.sh`
at repository root. [Offline log](offline.log) records tool versions,
hashes of sources, fixtures and replay inputs, FDEs, relocation slots,
selected disassembly and both builds. Only local Rust probes and static
analysis run. No captured execution.

## Evidence

VAs in .text are file offsets plus 0x1000. The occupied caller at
0x42061db reaches 0x3ce5cf0. Its tree arm calls 0x3903700 and reloads
length even on misses. SETB after comparing with 32 selects conversion.
0x3ce5ee9 collects survivors and 0x3ce5f76 installs a head-zero ring.
See ../delete-repair-359e880 for the seven deletion dependency checks.
0x4206408 calls the forward cursor at 0x390eca0 for remaining tree rows.
The cursor ascends exhausted edges, yields internal separators and
descends through the child immediately to the right. The source active
count is independent of destination updates.

## Implementation and comparison

Change types: non-ui
Proof of change: MergeSource owns a validated RemovalTree. SourceCursor
keeps the next edge across calls. Peek preserves the first residual
when the destination needs conversion. Ring traversal consumes only the
live interval. tests/physical.rs covers retaining the tree at 32, a miss,
then converting at 31. The public Tree payload is now SourceTree.

The source-remove and tree-source replays compare uninstrumented results
against decoded paths and arithmetic models. Snapshot instrumentation
checks destination order. Those models use logical survivors. The new
compare.py additionally takes actual repaired images from the Rust probe
and applies the decoded 0x390ecab forward loop in check_cursor.py.
It compares every Rust cursor coordinate with the decoded result and
checks both streams against independently filtered original rows.
The trace contains only rebased offsets. Allocation calls are intercepted.

Test results: 39 locked tests per profile. Each build matched 90 removal
sequences (622,588 bytes), 66 uninstrumented caller cases (1,021,465
bytes), and 78 instrumented cases (1,290,496 bytes and 11,562 ordered
events). These sets overlap. The first new fixture run regenerated random
payloads during bulk construction and correctly failed the output check
(see fixture-negative.log). Bulk construction now uses the original
payloads. No Rust changes followed that failure.
Runtime logs: offline.log. No byte masks or new placement claims.

## Results and limitations

Both builds matched 5,211 coordinates (612 separators) across 45
repaired images and 748,992 output bytes each. Mutating the threshold,
removal key or first residual failed. The 769 decoded releases are
observations only. The Rust image remains allocated as a unit.
Valid disjoint inputs and successful allocations assumed. No allocator,
panic, whole-function codegen or full gate claim. Next establish release
order during sibling merging and subsequent cursor exhaustion.
