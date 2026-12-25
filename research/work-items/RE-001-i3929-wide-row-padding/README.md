# Does the copy include the gap after the byte at offset 42?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The destination combines two indexes at stride 112.
The word and byte at 40 and 42 end the first group.
The next store begins at 48. No instruction writes
offsets 43 through 47. Later the four bytes at 88 are
written before the eight at 80, then a 20-byte suffix
finishes the row.

The model separates the two trailing byte arrays from
the aligned fields. It assumes a writable row and valid
counter pointers. The progress increment precedes the
checked enumeration step. Its overflow location resolves
to the iterator adapter rather than a slice bounds check.

Run python3 research/work-items/RE-001-i3929-wide-row-padding/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 167/173 raw, 165/165 fixed, 2 placements
and 173 mutations. No captured code runs.
