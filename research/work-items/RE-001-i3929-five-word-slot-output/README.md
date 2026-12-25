# Which bytes survive the two wide zero stores?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The first store clears bytes zero through fifteen. The
second wide store starts at 24. Between them a single
word at 16 receives eight. The output reconstruction
starts with nonzero bytes to expose any unwritten gap.
The function returns the original destination address.

The relative data reference is checked alongside the
neighboring entry 48 bytes later. Both have the same
preceding marker but point to different functions. The
model assigns no ownership meaning to the middle word.

Run python3 research/work-items/RE-001-i3929-five-word-slot-output/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 22/22 raw, 22/22 fixed, 0 placements
and 22 mutations. No captured code runs.
