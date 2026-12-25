# Do the three forwarding entries share one cursor implementation?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The 27 sites split into groups of nine. Each group calls
a different entry. The entries preserve the argument
registers and lead to three distinct functions. Each child
reads state bytes 32 and 33 before writing one to 32.
With prior state one and nonzero remaining length it reads
one byte, advances the pointer at 16 and decrements the
length at 24.

Only the jump opcode in each entry is fixed. The verifier
therefore checks all source edges, resolves the three
displacements and follows the cursor stores at each child.
The child prefixes establish a shared operation without
claiming the complete functions are interchangeable.

Run python3 research/work-items/RE-001-i3929-three-cursor-transfers/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 3/15 raw, 3/3 fixed, 3 placements
and 15 mutations. No captured code runs.
