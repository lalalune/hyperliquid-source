# Which allocations belong to each 72-byte slice element?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

0x458ea60 loads the length from stack offset 16 at +811 and
calls 0x4532b50 at +816. The callee advances by 72 and reads
a byte capacity at field offset 8. It passes that capacity
unscaled at +114. The map at offset 32 instead scales by
eight then five for its release at +228.

The unwind path advances one row and calls 0x452d280 at
+332. That helper uses the same 40-byte scale at +111 and
+115 and the same step 0x39077c0 at +182 as the parent at
+278. Neither release covers the slice allocation.

The [probe](probe.rs) uses a byte vector and an ordinary
ring or tree enum. The two outer words are opaque and the
step is external. Next trace who owns the slice storage.

Run python3 research/work-items/RE-001-i3929-slice-byte-map40/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 332/356 raw, 332/332 fixed, six placements
and 356 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
