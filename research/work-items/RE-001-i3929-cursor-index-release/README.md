# Is the final cursor word a byte offset or an index?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2434bc0 the initial call and the back edge both
invoke 0x2445700 with the same stack result area. A
null first word ends iteration. The word at rsp+16
is shifted left four before addition to the base.
The resulting address reaches 0x2cdacc0 and supplies
the handle for the subsequent count operation.

The loop hoists the slow target into r12. The landing
path reaches the same slot through a separate reference.
The probe assumes a valid initialized item per cursor
and models absence via a nullable base. It leaves the
middle word opaque. Trace how the iterator bounds its
index to establish the producer side.

Run python3 research/work-items/RE-001-i3929-cursor-index-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit 16.
[Records](records.json) show 127/152 raw, 124/124 fixed, 7 placements
and 152 mutations. No captured code runs.
