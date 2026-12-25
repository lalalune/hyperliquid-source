# Do the two indexed clears address the same flag?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The indexed stores at 0x5a49cee and 0x5a49d04 look
identical. The incoming values of r15 distinguish them.
At 0x5a49c40 state three at +1458 calls on +672 and
clears +1457. Zero enters a separate gate at +633.
There state three permits a read at +120. Its value
three selects a direct tail. Five calls on +184, drops
a buffer at +144 and clears +121.

During unwind the buffer skip can reach the later store
while retaining index 121. The probe assumes valid
buffer storage in the live arm. The flag meanings remain
unknown. Look for writes to both offsets on entry.

Run python3 research/work-items/RE-001-i3929-state-specific-clear/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 185/209 raw, 181/181 fixed, 7 placements
and 209 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
