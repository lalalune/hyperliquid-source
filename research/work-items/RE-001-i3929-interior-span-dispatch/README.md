# Which arm frees storage after destroying its contents?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Four direct calls enter 0x36d9c30 and one enters
0x3cef670. A 64 byte prefix shifts the selector and
the two span loads. The row case adds 16 to the base
and walks by 40, passing the interior to 0x392ffe0.
The length comes from two words beyond the pointer.

At +52 exhaustion exits. At +227 the landing loop
resumes unwind directly. Only the dynamic arm reaches
the deallocation slots. The [probe](probe.rs) assumes
a valid initialized range and leaves the middle word
opaque. Next locate the owner of the row storage.

Run python3 research/work-items/RE-001-i3929-interior-span-dispatch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 458/504 raw, 456/456 fixed, 12 placements
and 504 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
