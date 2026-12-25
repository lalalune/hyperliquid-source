# Which allocation survives until the second label is ready?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The dynamic entry constructs Yes and No in separate allocations.
Each has a different failure edge, passing alignment one and
the corresponding byte count. The output stores begin only
after both allocation checks and both literal writes.

The landing sequence at +140 passes the saved first pointer
and size three to the release slot, then resumes unwinding.
The Rust model uses two owned strings and a sized deallocation
adapter. The evidence establishes the literal bytes and
ownership paths but leaves the caller's interpretation open.

Run python3 research/work-items/RE-001-i3929-paired-label-unwind/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 143/167 raw, 143/143 fixed, 6 placements
and 167 mutations. No captured code runs.
