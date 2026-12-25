# How do seven cursor drops separate row size from entry size?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Row | Map offset | Ring stride | Tree step | Unwind drop |
| --- | --- | --- | --- | --- | --- |
| 0x59d0380 | 104 | 32 | 32 | 0x51dcbd0 | 0x5959460 |
| 0x59d1730 | 56 | 8 | 32 | 0x51df460 | 0x59450b0 |
| 0x59d3ab0 | 56 | 24 | 96 | 0x51e11e0 | 0x594ed40 |
| 0x59d3e10 | 56 | 24 | 16 | 0x51db960 | 0x5948320 |
| 0x59d4740 | 56 | 24 | 112 | 0x51e78c0 | 0x594ec90 |
| 0x59d48f0 | 56 | 24 | 96 | 0x51e11e0 | 0x594fa50 |
| 0x59d52b0 | 56 | 24 | 112 | 0x51e78c0 | 0x594f8b0 |

The [probe](probe.rs) derives the remaining count from end and
front. Index multiplication at +117 agrees with both capacity
multipliers. The load at +125 distinguishes field offsets. The
96-byte pair needs an extra scale by three and its tree call
moves from +262 to +278. All seven landing helpers agree with
their parent on the step and ring stride. The two pairs reuse
compiler bodies and have distinct landing targets. Other layouts
of the same length fail byte comparison.

An initial IntoIter probe emitted a returning call on normal
release. Cursor uses a borrowed allocation guard and a separate
step output. Normal release now ends in the observed tail jump.
The cold tree arm passes a snapshot to an external step stub.
Only the caller ABI and cleanup paths are modeled. The stub
does not reconstruct traversal. The field types are stand-ins.
Next trace producers for the two 96-byte landing targets.

Run python3 research/work-items/RE-001-i3929-cursor-row-guards/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450, loop rotation header limit and likely weight two.
[Records](records.json) show 2790/2951 raw, 2755/2755 fixed, 49 placements,
19 calls and 2951 mutations. No captured code runs.
