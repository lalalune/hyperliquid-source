# Can the trailing buffer leak when the first action unwinds?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5b20230 the first call receives the base. Both its
return and its landing path read capacity at +152 and
skip deallocation for zero. For positive capacity the
pointer at +160 and unscaled capacity reach 0x64df4a0.

The ordinary path restores registers and jumps through
that slot. The landing path calls through it and resumes
unwinding. A Rust destructor followed by automatic field
cleanup reproduces both. The model leaves the first 152
bytes opaque. Inspect the caller for a length write at
+168 to distinguish a vector from other buffer owners.

Run python3 research/work-items/RE-001-i3929-byte-tail-after-head/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 81/92 raw, 76/76 fixed, 4 placements
and 92 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
