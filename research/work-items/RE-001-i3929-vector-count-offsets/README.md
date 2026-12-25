# Which row widths explain both the normal and landing loops?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Outer guard | Count field | Row width | Landing item |
| --- | --- | --- | --- | --- |
| 0x2326b60 | 0x2300520 | 88 | 104 | 0x22fca20 |
| 0x2328510 | 0x2303cb0 | 104 | 120 | 0x2301050 |

The two outer guards multiply capacity by their row widths at
+24 and +66. The [probe](probe.rs) retains Vec cleanup for both
layouts. Only bytes 22, 35 and 136 differ in the compiler bodies.
The first selects the count pointer 16 bytes before row end.
The others advance normal and landing loops by the same stride.

The count slow path loads slot 0x64e4cb8. Both loops agree
with the landing item on the inner vector helper 0x23121e0.
Six direct calls are checked. The outer guards and individual
items remain outside this claim. The prefix and trailing word
are opaque. Next locate the writer of the count pointer.

Run python3 research/work-items/RE-001-i3929-vector-count-offsets/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 272/328 raw, 272/272 fixed, 14 placements
and 328 mutations. No captured code runs.
