# Does the stack byte hold the result?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The wrapper keeps the incoming destination in rbx and
passes one and the address of the last byte of its stack
reservation in the next two argument registers. The direct
callee independently saves the incoming destination. It
calls through r14 twenty times and writes bytes at every
offset from zero through nineteen in order.

Both routines return the original pointer. A twenty-byte
array models the result. The stack byte is uninitialized
storage in the probe. The child overwrites rsi and edx
before its first call, so the extra arguments do not
establish a source signature. Only the wrapper is counted.

Run python3 research/work-items/RE-001-i3929-twenty-byte-forward/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 28/32 raw, 28/28 fixed, 1 placements
and 32 mutations. No captured code runs.
