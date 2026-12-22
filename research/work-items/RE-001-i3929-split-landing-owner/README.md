# Which failures delegate cleanup of the entire head?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x4c2fb10 the first call takes base+48. Its landing
pad passes the base to 0x4c2bcd0. In contrast, failure
inside the callback sequence retains only the outer
count operation. Separate double-failure calls use
the same slot at 0x64df4c0.

The normal inlined path tests a full word at the base.
The delegated helper tests only its low byte. The probe
matches the parent body and binds the child target,
without claiming identical child code. The predicates
agree for zero and values with nonzero low bytes. A
value of 256 separates them. Check the producer before
assuming equivalence. Only the parent is registered.

Run python3 research/work-items/RE-001-i3929-split-landing-owner/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 202/232 raw, 200/200 fixed, 8 placements
and 232 mutations. No captured code runs.
