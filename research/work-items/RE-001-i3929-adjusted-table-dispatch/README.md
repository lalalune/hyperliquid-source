# Which word supplies the table index and where does underflow go?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The incoming slot leads to a wrapper that advances rdi
by sixteen. The child reads the word at the resulting
address. Subtracting 134 with a borrow selects 20 instead.
After decrement this is index 19, leading to 0x3d8eaf6.
An original value of 134 takes the out-of-range edge.

The verifier sign extends each of 90 displacements relative
to the table base. All land on decoded instructions in
the child, with 31 distinct destinations. The comparison
counts only the forwarding entry. Neither the table nor
the child is registered a second time.

Run python3 research/work-items/RE-001-i3929-adjusted-table-dispatch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 5/9 raw, 5/5 fixed, 1 placements
and 9 mutations. No captured code runs.
