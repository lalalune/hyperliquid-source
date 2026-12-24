# Why does the trailing map drop first?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +1399 and +1797 in 0x3ddbe40 the same stack address
at +104 passes to 0x3ddd7f0. The first load from the object
reads offset 24. A ring release uses 32 bytes per entry and
the tree path calls 0x3905690. Only then does the function
read the base capacity. The shift by two and scale by five
at +175 and +179 repeat at +225 and +229 on unwind. The
normal tail jump at +194 and landing call at +235 share
slot 0x64df4a0.

The [probe](probe.rs) places a vector at zero and explicitly
drops the map at +24. Rust field cleanup releases the vector
even if the tree step unwinds. This reproduces the order and
leaves the payload types open. The step is an external boundary.
Next trace writes to the shared stack location in the caller.

Run python3 research/work-items/RE-001-i3929-map-before-vector20/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 229/249 raw, 229/229 fixed, five placements
and 249 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
