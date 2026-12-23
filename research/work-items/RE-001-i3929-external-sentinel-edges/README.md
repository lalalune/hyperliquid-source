# Which sentinel values return locally before the first child load?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

One entry returns on byte two at +104. Its child reads
and replaces another state byte at +89. The two tests
therefore concern different fields. The other entry
compares zero with the first word. Signed subtraction
overflows only for the high bit alone. Zero itself enters
the child and skips its first release there.

Both conditional branches cross their function boundaries.
Each displacement is checked against the linked child
entry separately from the local unplaced edge. The
fallthrough return and both condition opcodes stay fixed.

Run python3 research/work-items/RE-001-i3929-external-sentinel-edges/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 15/23 raw, 15/15 fixed, 2 placements
and 23 mutations. No captured code runs.
