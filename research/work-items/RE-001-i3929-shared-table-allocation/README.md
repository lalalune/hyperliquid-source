# Which size and address reach the inner deallocator?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a8c180 the value 1000000000 at +312 skips the table
and its trailing helper. Otherwise a nonzero mask n at +248
gives 48*(n+1) row bytes before the pointer at +240.
Adding n+1 control bytes and 16 more bytes yields 49*n+65.
The probe assumes valid allocation bounds for the unchecked
arithmetic. It models the observed offsets without assigning
a domain type to the rows.

On the ordinary path +64 goes to 0x5a4d200. The landing
path uses 0x5a5b1e0 at +56. Both reach a separate weak
count at +8 protecting 1864 bytes of outer storage.

Run python3 research/work-items/RE-001-i3929-shared-table-allocation/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 345/402 raw, 334/334 fixed, 17 placements
and 402 mutations. No captured code runs.
