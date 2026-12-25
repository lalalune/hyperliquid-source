# Which size reaches the shared landing call?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call at +410 in 0x4f35f30 enters 0x4f2f730.
The optional payload decrements a handle at +32. Its
last release goes through 0x64e5be0 to 0x5a8b8e0.
Both the return and landing paths reload capacity
from the first word after that call.

The nonzero landing path jumps at +192 to the common
free at +233 with zero flags. The other landing path
takes size and alignment from the dynamic table.
The [probe](probe.rs) models the buffer as a string
and leaves the handle target opaque. Next establish
the meaning of the word before the handle.

Run python3 research/work-items/RE-001-i3929-atomic-buffer-landing/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 227/247 raw, 227/227 fixed, 5 placements
and 247 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
