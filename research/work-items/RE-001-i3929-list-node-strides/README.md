# Which size belongs to the list and which to its items?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Eight bodies update the next node from +24 and clear
its back link at +32. The node release is always 40 bytes.
The enclosing tag instead moves by zero, 32 or 64 bytes.

| Item bytes | Prefix | Functions |
| --- | --- | --- |
| 22 | 0 | 0x36ce890, 0x36d9ff0, 0x3ceef50 |
| 22 | 32 | 0x36d1e10, 0x3cf4ca0 |
| 2064 | 0 | 0x36d4bf0 |
| 2064 | 64 | 0x36d2100, 0x3cf4f90 |

The smaller item scale uses 5c, c+4(5c), then adds c.
The larger multiplies by 0x810. Both start with capacity
c in the node. Each equal-length alternative with the
wrong prefix fails comparison. The four Rust layouts
explain the release sizes but leave item contents open.
Check reads inside occupied nodes to recover the fields.

Run python3 research/work-items/RE-001-i3929-list-node-strides/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 2300/2428 raw, 2300/2300 fixed, 32 placements
and 2428 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
