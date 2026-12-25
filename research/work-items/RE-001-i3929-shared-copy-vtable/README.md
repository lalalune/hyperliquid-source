# Which table is returned by the copy method shared at two slots?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two relocation-backed tables have a null drop entry,
size 17 and alignment 1. Their first method entries differ,
but both +32 slots point to this function. The successful
return places 0x6433038 in rdx regardless of the entry used.
The function copies byte 16 and the leading 16 bytes into
new storage. Failure passes alignment one and size 17.

A Rust trait object models the two-word return and the
copy method. The first method is a layout placeholder.
Only the copy body is compared. Neither full table nor
either first method is claimed as reconstructed.

Run python3 research/work-items/RE-001-i3929-shared-copy-vtable/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 46/58 raw, 46/46 fixed, 3 placements
and 58 mutations. No captured code runs.
