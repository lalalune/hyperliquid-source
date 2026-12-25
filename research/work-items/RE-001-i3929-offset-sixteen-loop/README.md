# Why does the first cleanup argument differ from the free pointer?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call at +964 in 0x3ce81a0 enters 0x3cf39d0.
Negation overflow skips the vector. Otherwise the base
in rbx stays available for deallocation while the first
element argument advances 16 bytes into the allocation.

Both loops advance by 352 before calling 0x3d85960 on the
current interior field. The landing path continues with
the saved next pointer. Both frees multiply capacity by
352 and use the original base. The [probe](probe.rs)
uses two prefix words and an opaque 336 byte remainder.
Next check the prefix against the element constructor.

Run python3 research/work-items/RE-001-i3929-offset-sixteen-loop/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 184/206 raw, 182/182 fixed, 6 placements
and 206 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
