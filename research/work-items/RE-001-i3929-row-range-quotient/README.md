# How does the endpoint difference become an element count?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3d56030 the function subtracts the start pointer
from the end, shifts by three and multiplies by a constant
whose product with 19 wraps to one. For a valid range of
whole rows this divides the byte distance by 8 times 19.

The two 152-byte pointer steps confirm the inferred width.
The ordinary path releases a byte vector then passes +24
to 0x3d5af10. The landing loop instead calls 0x3d54d70 on
each remaining row. The probe assumes ordered endpoints
within one allocation. Inspect the producers to verify
that precondition and identify the 128-byte suffix.

Run python3 research/work-items/RE-001-i3929-row-range-quotient/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 133/151 raw, 131/131 fixed, 5 placements
and 151 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
