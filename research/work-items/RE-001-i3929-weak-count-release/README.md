# When is the 56-byte allocation released?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The relative relocation for 0x64e6f38 points to 0x5a8df90.
This identifies a stored target. Its runtime caller remains open.
The payload map starts at +24 within the allocation. Ring
cleanup scales by 32 and the tree loop calls 0x51dcbd0.

Both exits compare the allocation pointer with -1 at +163
and +214. Six bytes later each atomically decrements the
word at offset eight. A zero result leads to size 56 and
slot 0x64df4a0. Normal cleanup jumps at +195. The landing
path calls at +237 before resuming unwind.

A stock Arc probe emitted a returning call on the normal path.
The [probe](probe.rs) uses a weak token around the payload drop
and reproduces the tail jump. Release and acquire are source
choices compatible with this x86 result. The first count and
application type remain inferred. The tree step is external.
Next identify the load that consumes the relocated pointer.

Run python3 research/work-items/RE-001-i3929-weak-count-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 235/251 raw, 231/231 fixed, five placements
and 251 mutations. No captured code runs.
