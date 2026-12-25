# Which input controls the final allocation size?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3d573d0 the value at +8 enters the loop counter.
The value at +16 survives in r12 until both release
paths multiply it by 152. Empty iteration can therefore
still release reserved storage.

The element loop calls 0x3d5af10 at row+24. The landing
loop instead passes each remaining row to 0x3d54d70.
These are the same two helpers seen in the range walker
at 0x3d56030. Here the two allocation releases also
pin down the capacity field. The raw-parts model assumes
a unique valid allocation with length at most capacity.
Check the parent for the matching allocation request.

Run python3 research/work-items/RE-001-i3929-range-versus-owner/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 197/222 raw, 194/194 fixed, 7 placements
and 222 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
