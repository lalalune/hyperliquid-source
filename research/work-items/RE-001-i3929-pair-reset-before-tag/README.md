# Can an empty payload bypass the reset of the trailing fields?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The calls at 0x35cab8f and 0x3b88a2e use stack bases
of rsp+64 and rsp+48. Both parents copy three adjacent
sixteen-byte blocks starting at base+32. Those blocks
include the predicate and both stores in the callees.

At 0x36e1730 and 0x3d160b0 a nonzero word at +32
causes stores of eight and zero at +56 and +64 before
the tag at the base is examined. Thus even the empty
arm can perform the reset. The probe puts this work in
Drop before automatic field cleanup. Neither the meaning
of eight nor the source type of the pair is established.
Trace subsequent reads of the copied fields next.

Run python3 research/work-items/RE-001-i3929-pair-reset-before-tag/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 642/674 raw, 642/642 fixed, 8 placements
and 674 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
