# Which pointer is freed after a partially consumed row iterator?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The remaining interval runs from the second word to the
fourth. Division by the 632-byte stride uses a high product
and a shift. Both an empty interval and the final decrement
enter the same capacity test. A nonzero third word causes
the original first word to be released with capacity times
632 bytes. A consumed prefix therefore changes the loop
without moving the allocation base.

The row drop model visits two pairs of optional buffers
and checks the two tags separately. The iterator owns
the storage. Unread portions of each row are opaque.

Run python3 research/work-items/RE-001-i3929-remaining-row-capacity/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 310/318 raw, 310/310 fixed, 2 placements
and 318 mutations. No captured code runs.
