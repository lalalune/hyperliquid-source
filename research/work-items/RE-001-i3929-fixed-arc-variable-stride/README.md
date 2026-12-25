# Which allocation changes with the element type?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Slots 0x64e7238 and 0x64e7210 point to 0x5a8c320
and 0x5a8e090. Subtracting the word at +24 from zero
selects a distinct helper on overflow. Otherwise a row
helper receives +24 and capacity is reloaded afterwards.

The two multipliers at +51 and +121 agree within each
body, 176 in the first and 616 in the second. The weak
release still passes 56 on both exits in both bodies.
The [probe](probe.rs) varies a const generic and models
the alternate payload with three words. Next inspect
the row helpers to determine the element fields.

Run python3 research/work-items/RE-001-i3929-fixed-arc-variable-stride/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 310/356 raw, 300/300 fixed, 14 placements
and 356 mutations. No captured code runs.
