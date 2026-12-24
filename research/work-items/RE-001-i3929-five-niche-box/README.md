# Which capacities still reach the field at +24?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call at +459 in 0x4f09cd0 enters 0x4f352c0. The
initial bias computes a wrapping difference from the
minimum signed word plus five. The unsigned comparison
selects one for smaller words. That path skips negative
values, covering five inactive states in the model.

Zero jumps to the field at +24. A positive capacity first
releases the buffer and then reaches the same 0x4f33bb0
tail. The [probe](probe.rs) puts the five states beside
a string and an opaque field inside a larger enum whose
dynamic arm reads a table. Next verify the inactive
values against constructor stores.

Run python3 research/work-items/RE-001-i3929-five-niche-box/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 198/218 raw, 198/198 fixed, 5 placements
and 218 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
