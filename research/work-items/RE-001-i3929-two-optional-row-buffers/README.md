# Which row buffers admit the high-bit sentinel?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The loop keeps a cursor at row offset 56. Its first
capacity is 56 bytes behind the cursor and has only a
zero test. The capacities at offsets 24 and 48 each
compare against the high bit before checking zero.
Skipping the second field still visits the third.
Skipping the third advances to the next row.

A vector and two optional vectors reproduce the three
guards. The remaining 96 bytes model only the observed
stride. Both the cursor advance and the outer allocation
size independently encode 168. No type is inferred for
the trailing bytes.

Run python3 research/work-items/RE-001-i3929-two-optional-row-buffers/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 186/194 raw, 186/186 fixed, 2 placements
and 194 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
