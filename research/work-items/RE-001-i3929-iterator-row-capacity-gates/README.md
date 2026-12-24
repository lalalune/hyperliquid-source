# Does the capacity test identify the row layout?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The 318-byte loops at 0x2828af0, 0x282a400 and 0x3d64fd0
compare against the high-bit sentinel and then zero.
The 266-byte loop at 0x59d2be0 uses signed
positive capacities instead. These predicates agree on
valid vector capacities and the sentinel but can differ
on other high-bit inputs.

The longer loops occur with tag offsets (48,336) and (56,352).
Subtracting the cursor bias recovers four buffer offsets.
Each tag equal to two suppresses only the buffer at tag+40.
The model uses raw storage for unknown fields and assumes
valid initialized buffers where reached. It does not infer
source types from the branch shape.

Run python3 research/work-items/RE-001-i3929-iterator-row-capacity-gates/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 600 and loop rotation header limit two.
[Records](records.json) show 1190/1220 raw, 1188/1188 fixed, 8 placements
and 1220 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
