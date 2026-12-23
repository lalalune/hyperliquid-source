# Which of the two equal allocations reaches the continuation?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Each entry allocates 32 bytes twice. The failure paths pass
alignments one and eight respectively. The second pointer
receives a word containing 32 and is released before the call.
The first receives a 32-byte input copy and reaches the helper.
Its saved pointer is released on normal return and unwind.

At 0x298a630 the helper receives the output base. At 0x5469310
it receives output+32, after which the caller fills a prefix
with a high-bit sentinel, a reference to address, length seven
and a zero tag. The probe assumes writable output and models
distinct helpers with the same opaque interface. It checks
neither helper's internal computation.

Run python3 research/work-items/RE-001-i3929-equal-size-scratch-lifetimes/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 350/424 raw, 348/348 fixed, 19 placements
and 424 mutations. No captured code runs.
