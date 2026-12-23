# Does the last call receive the first result or the temporary?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +26 the first helper gets the words at +56 and +64
and the preserved incoming argument. Its return in rax is
the third argument to the second call, alongside the saved
object and original incoming argument. The second call
also gets the stack pointer as its destination.

The last call receives that same stack address via r15.
The probe uses six words of storage and three opaque Rust
interfaces. The local layout models the observed handoff,
without asserting a source type or a particular caller.
No incoming direct caller is claimed. All three outgoing
destinations have independently checked unwind extents.

Run python3 research/work-items/RE-001-i3929-three-call-stack-handoff/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 58/69 raw, 57/57 fixed, 3 placements
and 69 mutations. No captured code runs.
