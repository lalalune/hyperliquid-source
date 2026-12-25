# How does a control bit locate the child inside a 632-byte bucket?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

A 16-byte control group yields a mask of occupied lanes.
The lowest set bit selects a lane. Its index is negated
and scaled by 632 before subtracting another 608. This
places the child 24 bytes into the reverse-indexed bucket.
Advancing one control group moves the data base back
by 10112 bytes. Only a child call decrements the live count.

A 24-byte key and 608-byte value reproduce that geometry
without identifying their source types. The separate
capacity path rounds the bucket area up to 16 and adds
the control storage even when no values remain.

Run python3 research/work-items/RE-001-i3929-reverse-bucket-payload/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 219/225 raw, 217/217 fixed, 2 placements
and 225 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
