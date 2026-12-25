# What does the state byte at offset 544 select?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The calls at +8929 and +8959 in 0x5a82670 enter 0x5a3d370.
State three forwards the address at +128 to 0x5a3c400.
Zero releases two handles. Other states exit without either action.

For zero, the first decrement uses the pointer at +8 and
the second uses +16. The landing path repeats only the second.
Relative relocations resolve the two slow slots to 0x5a8d7c0
and 0x5a8b3e0. The [probe](probe.rs) gives only the first
slow call an unwind edge. This models the observed cleanup
without inferring the original state names. Next locate the
transition that installs the field for state three.

Run python3 research/work-items/RE-001-i3929-paired-state-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 115/131 raw, 111/111 fixed, 5 placements
and 131 mutations. No captured code runs.
