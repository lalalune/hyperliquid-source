# Do both dynamic entries prepare the same argument for the User pattern?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The relative entries at 0x6433278 and 0x64a1728 resolve to
0x24a77e0 and 0x53d4e60. Both follow two pointer loads, copy
16 plus four bytes to the stack, and pair the stack pointer
with the callback at 0x150d0c0. The output call resolves to
0x1680500 and receives the same static User pattern.

The Rust model explicitly supplies the observed pattern and
models the two calls as external interfaces. It establishes
the copied width and argument order. It does not identify a
source type or infer the rendered text of the 20 bytes.

Run python3 research/work-items/RE-001-i3929-user-format-argument/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 124/148 raw, 124/124 fixed, 6 placements
and 148 mutations. No captured code runs.
