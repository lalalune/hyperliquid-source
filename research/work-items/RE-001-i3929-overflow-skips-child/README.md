# Which inner word bypasses the tag-three child?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

On tag three, zero minus the word at +8 overflows only
for the minimum signed word. That edge returns. The other
edge jumps to 0x2311260 with the field address, not its
contents. Neither edge takes the direct sized releases.

For other tags a positive signed +24 controls release of
+32. The subsequent compare uses the low 32 bits of the
saved tag against two, then tests the full word against
zero. Only a nonempty +16 can reach the final release of
+8. The model assumes valid allocations and leaves the
child opaque.

Run python3 research/work-items/RE-001-i3929-overflow-skips-child/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. LLVM common-destination branch folding threshold is set to zero to retain the separate tag and length exits. This is a local compiler setting, not a claim about the node build.
[Records](records.json) show 102/113 raw, 101/101 fixed, 3 placements
and 113 mutations. No captured code runs.
