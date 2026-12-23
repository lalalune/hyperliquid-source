# Where does the 248-byte vector release its outer allocation?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The registered caller 0x4f2fc30 calls 0x5b4ff50 at +7.
It multiplies capacity by 248 at +24 and +69. The normal
jump at +40 and unwind call at +78 use slot 0x64df4a0.
A second call from 0x4f38ef0 at +188 reaches the same callee.

The [probe](probe.rs) reproduces the callee with Vec's Drop
implementation. It walks 248-byte elements and reads a map
at +24. The jno at +109 passes over tree setup to the ring.
The inner release uses capacity times 96. The normal step at
+230 and the step at +150 in landing helper 0x5b11ba0 both
reach 0x51dda90. This leaves outer release to the caller.
Only the 311-byte callee enters the registry here.

The ordinary enum models arm order. Opaque fields stand for
unknown payload and the step and allocator are external.
Next compare the iterator that holds a moving cursor over
the same row size.

Run python3 research/work-items/RE-001-i3929-tree-first-row248/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 294/311 raw, 291/291 fixed, five placements
and 311 mutations. No captured code runs.
