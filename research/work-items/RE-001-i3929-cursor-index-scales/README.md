# How can two 421-byte cursor drops have different row sizes?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Caller adding row size | Row | Map offset | Entry stride | Landing helper |
| --- | --- | --- | --- | --- | --- |
| 0x3d60330 | 0x34ac270 | 72 | 16 | 48 | 0x3d56f80 |
| 0x3d60c20 | 0x34a9b50 | 40 | 8 | 32 | 0x3d548b0 |

Each wrapper adds one row at +10 before calling at +14.
0x3d74740 supplies two more calls to the larger case.
The index at +117 uses nine or five units of eight bytes.
The same factors appear at +301 and +395 on the capacity
release paths. The helpers repeat the parent tree targets
0x3904b80 and 0x3905690 at +150 and +134 respectively.

The [probe](probe.rs) derives length from cursor distance
and keeps a separate allocation guard. Swapping compiler
bodies fails byte comparison. Opaque row fields and the
external tree step leave traversal and concrete payloads
open. Next trace the saved item at the start of each wrapper.

Run python3 research/work-items/RE-001-i3929-cursor-index-scales/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 786/842 raw, 786/786 fixed, 14 placements
and 842 mutations. No captured code runs.
