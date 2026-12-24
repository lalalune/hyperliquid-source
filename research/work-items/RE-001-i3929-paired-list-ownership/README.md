# Can the second traversal run when the first list starts empty?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The empty branch at +40 advances to another head load at
+166 or +170. The two loops replace different heads (+8, +32),
clear separate tails (+16, +40) and publish distinct lengths
(+24, +48). Both free 40-byte nodes. The second list can be
nonempty even when the first traversal does no work.

The Rust model puts two linked lists in one variant.
At 0x36d99a0, 0x3d07b50 and 0x3f376f0 both loops scale capacity
by 2064. At 0x36db760, 0x3d0c4e0 and 0x3f3bca0 both scale it
by 22. The other populated variant uses a dynamic destructor.
The roles of the lists remain unknown. Trace insertion sites
to distinguish them.

Run python3 research/work-items/RE-001-i3929-paired-list-ownership/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 2562/2682 raw, 2562/2562 fixed, 30 placements
and 2682 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
