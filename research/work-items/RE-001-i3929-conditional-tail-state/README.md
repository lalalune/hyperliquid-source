# Which state transfers directly out of the function?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2aacbb0 the tag at +888 routes zero directly to
0x2a9fba0 through a conditional branch. State three loads
a pointer from +880 and tries to replace 204 with 132.
Failure dispatches through a table at pointer+16, slot +32.
Success and the remaining states share a return.

Only the zero-state displacement is relocated. The replay
applies that field before comparing branch destinations.
It checks the table offsets but leaves its runtime target
open. Trace the table initializer to identify that target.
The atomic ordering is a model choice for x86-64.

Run python3 research/work-items/RE-001-i3929-conditional-tail-state/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 48/52 raw, 48/48 fixed, 1 placements
and 52 mutations. No captured code runs.
