# How many handles remain live at each landing point?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The verifier checks 32 incoming direct calls to
0x2ac0710. A byte of four at offset 24 skips all
three handles. Otherwise the slots for the last
decrements at offsets zero, eight and sixteen resolve
to 0x5a8e3c0, 0x5a8e750 and 0x5a8e230 respectively.

The first landing path starts with the second handle.
An unwind from the second instead jumps at +92 to
+117 for the final handle alone. The [probe](probe.rs)
uses ordinary field order inside a manually gated
triple. It does not assign types to the pointees.
Next identify where state four is installed.

Run python3 research/work-items/RE-001-i3929-triple-state-bypass/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 126/154 raw, 126/126 fixed, 7 placements
and 154 mutations. No captured code runs.
