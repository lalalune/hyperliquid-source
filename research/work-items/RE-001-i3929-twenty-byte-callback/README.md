# Which word separates the callback and allocation exits?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Three direct calls reach 0x5a45d00. For a zero leading
byte the word at +8 is negated in a scratch register.
Only the signed minimum overflows. That edge loads the
object at +16 and its table, then jumps through table
slot zero. Without overflow the carry flag distinguishes
zero from a live allocation. A shift by two followed by
a fivefold address calculation yields 20 bytes per unit.

The other arm checks +16 for absence and obtains size
and alignment through +24, including after an unwind.
The probe models this as an optional boxed trait object.
Neither the callback type nor the element contents are
established. Trace the producer of the sentinel next.

Run python3 research/work-items/RE-001-i3929-twenty-byte-callback/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 183/195 raw, 179/179 fixed, 4 placements
and 195 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
