# Does the byte at +88 gate the entire destructor?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at 0x35c79b0 +1269 and 0x3b85a40 +1250 reach
0x36e0c60 and 0x3d134f0. Value two skips just the stores
of eight and zero to the leading words. Every path joins
at +26 for a load from object offset 96.

The [probe](probe.rs) separates a custom header reset
from automatic field cleanup. The buffer arm uses +104
and +112. Dynamic dispatch loads size after the callback
and reloads it during unwind. These checks fix the reset
boundary independently of the payload type. Next trace
which producer needs the original header preserved.

Run python3 research/work-items/RE-001-i3929-header-reset-scope/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 398/430 raw, 398/398 fixed, 8 placements
and 430 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
