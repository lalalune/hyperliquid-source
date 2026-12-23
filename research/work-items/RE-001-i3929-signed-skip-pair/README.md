# Which two first words suppress the middle helper?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at +490 and +522 in 0x3d70db0 reach 0x3d8d2e0.
The signed comparison against the minimum i64 plus two
at +23 skips to +51 for exactly the two smallest values.
Zero skips only the allocation release. It still reaches
the helper at 0x3d94740 with field offset 24.

At +51 the next test reads offset 152. A nonzero value
tail jumps to 0x3d63810. If the middle call unwinds the
same test at +94 gates a call to the same helper at +114.
The [probe](probe.rs) assumes valid storage for active
capacities and leaves payloads opaque. Next establish
which producer sets each sentinel.

Run python3 research/work-items/RE-001-i3929-signed-skip-pair/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 111/133 raw, 109/109 fixed, 6 placements
and 133 mutations. No captured code runs.
