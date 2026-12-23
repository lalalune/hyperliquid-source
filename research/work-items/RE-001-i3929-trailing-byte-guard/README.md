# Which byte gates cleanup after the iterator?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +2595 in 0x1d34940 the call reaches 0x1c59de0.
The wrapper passes its base to 0x28286e0, a registered
iterator drop. On return it reads a single byte at +120.
Values above one skip the next helper. Values zero and
one pass the address at +72 to 0x24716c0.

If the iterator unwinds, the comparison at +48 repeats
the same test. The normal tail jump at +32 and the call
at +61 thus receive a pointer 48 bytes before the tag.
The [probe](probe.rs) uses separate field destructors to
obtain the landing path automatically. Helper internals
are opaque. Next trace the writer of the two active values.

Run python3 research/work-items/RE-001-i3929-trailing-byte-guard/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 63/80 raw, 60/60 fixed, 5 placements
and 80 mutations. No captured code runs.

The window at 0x1c59de0 belongs to
[the bulk cleanup packet](../RE-001-foundation-bulk-cleanups/),
which labels the function as the drop of the DedupSortedIter in
the map loader 0x1d34940. The check requires that window to have
the same extent and target digest, and registers nothing itself.
