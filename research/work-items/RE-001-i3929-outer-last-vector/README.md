# Why does the cleanup visit offset 48 before offset 24?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The leading vector releases its buffer first. The field at
+48 then skips release on signed negation overflow or zero.
An optional vector reproduces these two paths. Neither path
skips the nested collection at +24.

The loop counts down the length from +40 in 24-byte steps.
Each inner capacity precedes its pointer by eight bytes.
The final release reloads the outer pointer from +32 and
scales capacity by 24 independently of length. The Rust
model uses explicit drops for the two flanking fields and
normal field cleanup for the middle one. The raw pointer
entry preserves the observed reload across the loop.

Run python3 research/work-items/RE-001-i3929-outer-last-vector/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 160/176 raw, 160/160 fixed, 4 placements
and 176 mutations. No captured code runs.
