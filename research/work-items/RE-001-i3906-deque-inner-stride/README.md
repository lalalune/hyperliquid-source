# Does the deque release 40 bytes per row or per inner element?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Both scales are 40. The unwind tail at 0x3dda9ab saves the exception
in RBX, passes R12 to 0x3d8a8c0 at 0x3dda9b1, restores the exception
argument and calls 0x63f0a50. The cleanup reads capacity, buffer, head
and length at offsets 0, 8, 16 and 24.

At function offset 97 a nonempty first slice branches to +217. The
loop at +256 advances by 40 and returns to +99 on exhaustion. When
length exceeds the space to the end, the wrapped loop at +128 walks
from the allocation base. Each tests the inner capacity at row+16
and loads its pointer at row+24. The calls at +159 and +292 both
multiply capacity by eight then five. The outer release at +196
uses the deque capacity with a separate multiplication at +172.
All three allocator references reach 0x64df4a0, resolved to 0x635de30.

Rebuilding the same row with 24-byte inner elements changes only
+156 and +289 outside relocations. The 48-byte control changes those
and +152 and +285. Both preserve all conditional branch destinations
and the outer release. This identifies the nested size even though
the two strides coincide. The application types remain unknown.
Next trace the constructor of the value passed in R12.

Static target analysis only. One complete FDE compares 285/297 raw
and 285/285 outside three fields. Flipping one bit at each position
either changes an edge or breaks comparison. Replay from repository
root with Rust 1.95.0 for x86_64-unknown-linux-gnu, Capstone and the
pinned FDE index

    python3 research/work-items/RE-001-i3906-deque-inner-stride/verify.py
    PYTHONPATH=tests python3 -m unittest test_deque_inner_stride_115
