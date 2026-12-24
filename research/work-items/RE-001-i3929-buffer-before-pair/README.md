# Which fields survive failure of the buffer arm?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Six direct calls reach 0x5a45860. The byte at +745
gates a second selector at +232. Three passes +240
to a helper. Five calls on +296 and releases the buffer
at +256 before clearing +233. Both the ordinary and
landing stores follow the conditional buffer release.

The landing call to 0x5a423a0 retains both the handle
choice and the following field. Its own normal and
landing edges both reach 0x5a52490, also used directly
when the count release fails. Grouping these fields
in the probe reproduces the two double-failure sites.
The caller must supply live buffer storage for state
five. The original payload type is unresolved.

Run python3 research/work-items/RE-001-i3929-buffer-before-pair/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 214/247 raw, 199/199 fixed, 12 placements
and 247 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
