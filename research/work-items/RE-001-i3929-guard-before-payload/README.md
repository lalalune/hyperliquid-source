# Which address survives the call on the following field?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +297 in 0x2cf9e80 and +162 in 0x2cfe8a0 the argument
is rsp. Slot 0x64504b8 also refers to 0x2dfcf00. The
wrapper saves the address at +8 before passing +16 to
0x2ded680. It loads the pointer through the saved address
after that call, including on the landing path.

Both last-count transfers resolve through 0x64e72f0 to
0x5a8d2d0. The normal transfer jumps, while the landing
path calls and resumes. The [probe](probe.rs) uses a
scoped guard to model the lifetime of the earlier field.
The extent of the payload is unknown. Next compare
the initializers at the two stack sites.

Run python3 research/work-items/RE-001-i3929-guard-before-payload/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 65/85 raw, 65/65 fixed, 5 placements
and 85 mutations. No captured code runs.
