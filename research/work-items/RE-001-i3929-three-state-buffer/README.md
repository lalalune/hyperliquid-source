# Which of three state checks suppresses the final clear?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Ten calls lead to 0x2a93ba0 and 0x2c826a0. A byte at
+3978 must equal three to enter cleanup. The checks at
+3968 and +3960 guard only the call on the field at +240.
After either inner skip the suffix still releases the
buffer at +152 in four-byte units, passes the word at
+144 to the second helper and clears +3977.

Failure of the first call replays the suffix. Failure of
the second on the ordinary path retains just the clear.
A second failure during unwinding reaches 0x64df4c0.
Scoped guards model these obligations. The buffer item
type remains open. Trace its writes to resolve it.

Run python3 research/work-items/RE-001-i3929-three-state-buffer/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 304/352 raw, 296/296 fixed, 14 placements
and 352 mutations. No captured code runs.
