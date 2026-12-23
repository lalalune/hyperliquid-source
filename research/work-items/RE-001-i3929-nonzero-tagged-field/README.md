# Does every nonzero word enter the tagged pointer path?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Each entry returns for a zero word at offset sixteen.
Otherwise it passes the field address to a different
child. Both children reload the word and mask its low
two bits. Tags two and three take an unsigned range
exit. Tag zero also returns. Only tag one reaches the
address adjustment by minus one.

The verifier follows the argument through both distinct
child prefixes. Those prefixes are supporting evidence
and add no coverage to the two entry bodies.

Run python3 research/work-items/RE-001-i3929-nonzero-tagged-field/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 30/34 raw, 26/26 fixed, 2 placements
and 34 mutations. No captured code runs.
