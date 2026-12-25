# Which cleanup path still owns the fixed allocation?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x4356a50 the call to 0x4355430 precedes a fixed
2560-byte release using the pointer at +992. Its landing
path repeats that release and delegates the entire tail
at +1024 to 0x43580b0.

The next ordinary call passes +1040 to 0x3da3ce0. If it
fails, only the vector release remains visible. Both
capacity calculations shift by nine. Although 2560 is
five times 512, these releases use distinct pointers and
ownership scopes. Trace the fixed allocation to test
the boxed-array model.

Run python3 research/work-items/RE-001-i3929-fixed-box-before-rows/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 139/176 raw, 136/136 fixed, 10 placements
and 176 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
