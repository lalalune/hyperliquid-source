# Does an unwind restart the entire sequence?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x51c16d0 eight distinct helpers take addresses spaced
200 bytes apart. The last transfer is a tail jump at +101.
The landing sequence begins with the second helper and has
six additional entry jumps. Their targets step backward
by 12 instruction bytes for each 200-byte field.

Each landing suffix therefore visits only the remaining
fields. The final helper is called here so cleanup can
resume the exception. Distinct Rust drop types reproduce
the target sequence. Their contents remain opaque. Inspect
the helper bodies to test whether their layouts also agree.

Run python3 research/work-items/RE-001-i3929-eight-field-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 179/240 raw, 172/172 fixed, 17 placements
and 240 mutations. No captured code runs.
