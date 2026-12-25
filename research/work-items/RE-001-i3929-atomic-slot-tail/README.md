# Does the last reference pass the counter address or the enclosing slot?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The first load follows a pointer at +16 or +40. The locked
decrement operates at that pointer. Only the zero result
adjusts rdi by the same field offset and transfers control
to a separate cleanup entry. The caller thus passes the
address of the pointer field. Even the two +40 copies use
different cleanup targets.

The model uses a release decrement on a valid live counter.
This instruction alone cannot identify a unique Rust memory
ordering or prove the allocation type. Two incoming dynamic
references identify the +16 instance.

Run python3 research/work-items/RE-001-i3929-atomic-slot-tail/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 51/63 raw, 51/51 fixed, 3 placements
and 63 mutations. No captured code runs.
