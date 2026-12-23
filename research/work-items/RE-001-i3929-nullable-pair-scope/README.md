# Does the null test at +8 suppress one release or both?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

In 0x4deb220 the branch at +11 reaches the epilogue
directly, skipping both decrements. With a nonnull
pointer the first decrement can instead branch at +20
to a load from +16. The second pointer is then used
without a separate null check.

The last-reference destinations are 0x5a8d7c0 for
the first and 0x5a8b3e0 for the second. The landing
path also uses the second slot. The [probe](probe.rs)
models an optional pair of nonnull handles. It does
not recover the pointee types. Next look for a writer
that initializes both words together.

Run python3 research/work-items/RE-001-i3929-nullable-pair-scope/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 90/110 raw, 90/90 fixed, 5 placements
and 110 mutations. No captured code runs.
