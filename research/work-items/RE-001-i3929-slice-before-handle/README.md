# Which empty cases still decrement a handle?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2ab1fe0 selector one passes +8 to 0x2aac2e0.
Other nonzero selectors return immediately. For zero,
a missing handle at +8 also exits. A missing slice at
+16 or zero length at +24 instead skips the free and
joins the atomic decrement at instruction +59.

The last handle transfers through 0x64e7298 to
0x5a8c980. The [probe](probe.rs) uses a tagged union
whose active member must agree with the selector and
releases a boxed byte slice before the count. The
original variant names are unknown. Next check whether
the producer emits both empty slice representations.

Run python3 research/work-items/RE-001-i3929-slice-before-handle/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 94/106 raw, 94/94 fixed, 3 placements
and 106 mutations. No captured code runs.
