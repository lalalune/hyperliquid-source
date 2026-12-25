# What moves between the two 68-byte count-release wrappers?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x2326b60 and 0x2328510 call 0x22fca20 and 0x2301050
respectively at +140. In the [probe](probe.rs), moving the
prefix from 32 to 48 bytes changes exactly bytes 7, 11 and
21. The first displacement addresses the guarded field.
The others load and pass a count owner 56 bytes later.

The atomic decrement at +12 skips the slow path on a nonzero
result. The call at +22 goes through slot 0x64e4cb8. Its
relative relocation points to registered Arc::drop_slow
0x5a8e7c0. Both wrappers use 0x23121e0 for vector cleanup,
with a normal jump at +38 and an unwind call at +49.

The guard models field spacing and leaves the inner vector
cleanup external. The intervening words remain unknown.
Release and acquire are probe choices. Next trace writes
to the count owner fields at offsets 88 and 104.

Run python3 research/work-items/RE-001-i3929-arc-field-displacements/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 100/136 raw, 96/96 fixed, ten placements
and 136 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
