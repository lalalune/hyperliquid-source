# Where does iteration resume if a row suffix fails?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2327150 the 432-byte step occurs in the ordinary
loop and in the landing loop. The overflow branch on
row+24 skips the suffix call but keeps the prefix call.
If 0x2313280 unwinds, the landing path still calls
0x22fdb10 on the current row. It then advances by 432
before 0x230ca00 handles each subsequent whole row.

The model places an optional value after a 24-byte
prefix and invokes it first in the row destructor.
The outer wrapper drops only initialized elements.
No buffer release is visible here. Trace the parent
to determine which object retains the allocation.

Run python3 research/work-items/RE-001-i3929-row-prefix-on-failure/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 139/167 raw, 139/139 fixed, 7 placements
and 167 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
