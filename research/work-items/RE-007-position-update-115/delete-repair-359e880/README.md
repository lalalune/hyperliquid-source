# RE-007 #3916 risk | Position deletion across internal separators

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 3147ac82037b0758c9697fdfe4d6ca0bd0ba9a95 the logical source map
lost the input topology. RemovalTree in src/node115-position-transition/src/tree.rs
now removes directly from validated rebased images. Caller integration is separate.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/delete-repair-359e880/replay.sh`.
[Offline log](offline.log) includes versions, input hashes, FDEs, selected
objdump ranges, per-body JSON and two builds. Only independent Rust runs.
The historical registry supplies compiler bytes for the dependency checks.

## Evidence

VAs in .text are file offsets plus 4096. Calls from 0x42061db and
0x3ce5d17 reach 0x3903700. On internal hits 0x35b8800 descends the
left subtree's right spine, removes the predecessor, then finds the
separator again. Moving the predecessor first in Rust gives the same
live slots as the subsequent pivot moves. 0x359e94e triggers repair at
four or fewer rows. Edge zero selects right, otherwise left. Both
branches compare pre-delete size plus sibling size against 12.
Below 12 merge through the separator into the left node, otherwise
steal one. 0x34af540 propagates internal underflow. 0x3903830 clears
the promoted root's parent. Header length changes once per hit.

## Implementation and comparison

Change types: non-ui
Proof of change: check.py rechecks seven complete registered rust-alloc
extents, six raw matches and one mismatch restricted to rel32 operands at
298 and 638 with both destinations decoded as 0x359e880. No masking.
The Rust 1.95 standard map is a layout oracle grounded by those matches.
Frozen allocation identities are paired bijectively on initial traversal.
For every live row the probe verifies key, payload, node identity and slot
via the distance between live key and value references. consume_order
also validates parent links, edge numbers and counts. Ascending, descending
and seeded mixed runs include internal hits and empty roots.
Test results: 38 locked tests per profile. Each build matched 5,505 hits,
16 misses, 376 internal hits, 16 collapses and 4,342,351 surviving row
observations. Three mutants rejected. A short non-root node is rejected
even with adjusted length.
Runtime logs: offline.log. No captured execution or network.

## Results and limitations

Assumes disjoint valid allocations. Dead bytes, free timing, panic behavior
and compiled identity of the independent implementation remain unmeasured.
No new window or gate. Next wire the removal image into source demotion.
