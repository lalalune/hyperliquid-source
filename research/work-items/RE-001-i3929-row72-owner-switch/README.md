# How does one caller dispose of two owners of 72-byte rows?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x3d7b3a0 calls 0x3d62670 at +178 and 0x3d87060 at +358.
The first callee subtracts the cursor at +29 to find the
remaining range. The second reads the length at +27 from
offset 16 of a vector. Seven direct calls are checked in total.

Both read a byte buffer at row offset 8 and a map at offset
32. Both multiply capacity by eight then nine on normal and
unwind release. Their distinct landing helpers 0x3d54a20 and
0x3d846c0 call 0x39077c0 at +182, agreeing with the parents.
The wrappers own the allocation around the rows. This claim
covers only these two wrappers.

The [probe](probe.rs) retains vector drop glue and a cursor
with a separate allocation guard. Traversal remains external.
The first and last words of a row are opaque. Next determine
which paths transfer ownership within the shared caller.

Run python3 research/work-items/RE-001-i3929-row72-owner-switch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 857/921 raw, 857/857 fixed, 16 placements
and 921 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-7): verify.py now tags the windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4); the other windows stay rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
