# How do four 56-byte vector drops separate three inner strides?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Calls checked | Ring stride | Tree step | Unwind item |
| --- | --- | --- | --- | --- |
| 0x2325cc0 | 3 | 32 | 0x2445350 | 0x2304540 |
| 0x23261c0 | 12 | 112 | 0x244ea80 | 0x23060e0 |
| 0x23280f0 | 11 | 16 | 0x24465c0 | 0x22fdd80 |
| 0x2329540 | 12 | 112 | 0x244ea80 | 0x2305590 |

Each vector drop multiplies the row index by 56 and tests the
map word at +24. The stride instruction at +111 is a shift by
five, a multiplication by 112 or a shift by four. The single
item drop reached from the landing path at +284 repeats that
stride at +22 and calls the same tree step at +150 as the vector
does at +230. The two 112-byte cases share a step and differ in
their unwind targets. Both alternative widths fail for every row.

The [probe](probe.rs) holds the active map arm manually so that
tree setup can be marked cold. Without the hint the tree preceded
the ring in the compiled body. The step and allocator are external
interfaces. The first 24 bytes and concrete entry types remain
unknown. Next compare insertion paths for the two wide cases.

Run python3 research/work-items/RE-001-i3929-vector56-strides/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two.
[Records](records.json) show 1156/1232 raw, 1152/1152 fixed, 20 placements,
38 calls and 1232 mutations. No captured code runs.
