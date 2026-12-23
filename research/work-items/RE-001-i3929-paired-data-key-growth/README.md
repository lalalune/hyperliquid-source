# Do the two serializers reserve five bytes together?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The flag at +27 enables two distinct writes. A full buffer
requests one byte for 0xa4. After that write the remaining
capacity is checked again and may require four bytes for
data. The other path skips both writes.

The continuation receives the same eleven-byte Unvalidated
label from two different addresses. The two growth calls
within each extent share one target. Across the pair both
that target and the continuation change. The probe supplies
the observed strings and models the continuation as opaque.
It makes no claim about later field encoding.

This packet registers only 0x44f6e80.
0x245b4b0 is already registered by
research/byte-windows/dep-vendored-crates-06.json.
It stays here as a checked comparison without a record.

Run python3 research/work-items/RE-001-i3929-paired-data-key-growth/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 174/190 raw, 174/174 fixed, 4 placements
and 190 mutations. No captured code runs.
