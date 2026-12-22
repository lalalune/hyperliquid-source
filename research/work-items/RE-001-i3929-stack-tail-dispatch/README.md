# How does the stack object at rsp + 1120 reach its final helper?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The call at +4077 in 0x2e375a0 follows an address calculation
for rsp + 1120. At 0x2ddeb60 the first argument advances
16 bytes for a call through 0x64e1088, which resolves to
0x15516f0. The saved base advances independently by 56 bytes.

The normal path jumps to 0x2dd79c0 at +31. The landing
path calls it at +46 before resuming the unwind. Thus the
two arguments are 40 bytes apart. The [probe](probe.rs)
models this spacing with an opaque middle field. The
last field is a placeholder of unknown extent. Next
identify its extent from the stack initializer.

Run python3 research/work-items/RE-001-i3929-stack-tail-dispatch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 45/65 raw, 45/45 fixed, 5 placements
and 65 mutations. No captured code runs.
