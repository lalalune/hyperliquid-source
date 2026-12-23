# Does a failed exchange fall through to the count release?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x2aadf50 the byte at +64 separates the two paths.
State three takes a pointer from +56. The locked exchange
expects 204 and installs 132. Success returns immediately.
Failure loads the table at +16 and tail jumps through +32.
Neither edge reaches the count operation.

State zero checks the pointer and size at +8 and +16.
Both skip edges and the release through 0x64df4a0 reach
the decrement. Its last-count slot resolves to 0x5a8c980.
The probe models the observed x86 operations. The original
memory ordering and callback identity are unknown. Trace
the table initialization to identify the fallback.

Run python3 research/work-items/RE-001-i3929-exchange-or-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 88/96 raw, 88/88 fixed, 2 placements
and 96 mutations. No captured code runs.
