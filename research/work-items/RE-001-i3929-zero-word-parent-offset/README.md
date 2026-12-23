# Which parent word is tested when the caller borrows a subobject?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The predicate compares one full word at offset 24 and
returns equality in al. All twelve calls in eight parents
use an additional displacement of 48. The effective word
is therefore at offset 72 from each observed parent base.

Four calls reuse r14. Their verifier follows its earlier
address calculation and checks for intervening register
writes. At the two later calls the caller immediately
tests al. This establishes a zero predicate without
assigning a container type to the enclosing data.

Run python3 research/work-items/RE-001-i3929-zero-word-parent-offset/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 9/9 raw, 9/9 fixed, 0 placements
and 9 mutations. No captured code runs.
