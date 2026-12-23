# Why is the body with an extra return two bytes shorter?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5a4a630 the conditional jump at +15 targets a
pop and return at +126. Displacement 109 fits in a
short branch. The rebuilt function instead shares the
exit at +152 with the flag clear. Displacement 131
requires a near branch. Four extra bytes there and
two saved at the shared exit explain the full gap.

The verifier follows paired successors from entry and
from both landing stores. It checks all decoded offsets,
including the two target returns sharing one source
exit. It binds each external branch to a compiler
relocation and a target address independently. Changing
the short exit or either flag offset breaks the check.
This does not determine the original compiler settings.
Try an alternative block placement pass next.

Run python3 research/work-items/RE-001-i3929-shared-return-distance/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) retain both full bodies by hash, six compiler
relocations and three mutation controls. The 188-byte source and
186-byte target have no aligned comparison. No captured code runs.
