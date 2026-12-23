# Why does a 24-byte bound precede two independent string copies?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The remaining byte count must exceed 24. For the model's
24-byte elements that requires at least two. Each failure
path references its own copy of the same assertion text
and its own location record. The locations are kept distinct.

Each empty value uses the dangling byte pointer and skips
allocation. After the first copy succeeds the second failure
can release the first pointer using its original length.
Only the success path writes all six output words. The model
uses valid string iterators and uninitialized output storage.
The comparison cannot distinguish all layout-compatible types.

Run python3 research/work-items/RE-001-i3929-pair-clone-precondition/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 432/510 raw, 422/422 fixed, 22 placements
and 510 mutations. No captured code runs.
