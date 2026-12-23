# When is the incoming third argument forwarded in the fourth register?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Every state byte except one moves the third input to rcx,
sets edx to eight and tail jumps. State one enters a
non-returning path instead. The linked diagnostic contains
the standard unreachable message. Its location record
points into serde_json/src/ser.rs at line 747, column 42.

The model uses unreachable!() to reproduce the cold path.
The local source location naturally differs, so the probe
checks the linked record and relative pointer independently.
The immediate eight is a value, with no assumption about
the type or length of either incoming pointer.

Run python3 research/work-items/RE-001-i3929-serializer-eight-tail/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 30/44 raw, 28/28 fixed, 4 placements
and 44 mutations. No captured code runs.
