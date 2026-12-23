# Where does a 32-byte ring sit relative to the tree-capable map?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Drop | Calls | Map offset | Tree step | Conditional tail |
| --- | --- | --- | --- | --- |
| 0x2301750 | 36 | 0 | 0x244be40 | 0x24752b0 |
| 0x594b380 | 8 | 0 | 0x51e48d0 | 0x524d700 |
| 0x2315db0 | 1 | 32 | 0x244be40 | none |

The first two entries multiply ring capacity by 32 at +45 and
drain a tree at +166. Both exits check the word at offset 32.
For the minimum signed word they pass offset 40 to the same
helper through a jump at +203 or an unwind call at +236.
The third entry releases an unconditional ring before the map
and has two shifts by five (+22, +56). A shift by four fails
at the immediate in each body.

The [probe](probe.rs) represents the inactive tail as a manually
held ring, preserving the capacity niche. The actual payload
remains unknown. The step, conditional tail and allocator are
external interfaces for a compile-only build. The default block
order put tree setup before ring release. A cold tree hint with
likely weight two reproduced the observed order. Next recover
the conditions under which callers enable the tail.

Run python3 research/work-items/RE-001-i3929-ring32-field-order/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 225 and loop rotation header limit two.
[Records](records.json) show 660/713 raw, 653/653 fixed, 15 placements
and 713 mutations. No captured code runs.

Registry note (2026-12-23). RE-001-foundation-record-head registered 0x2315db0
first, so merge 25c56c828f dropped this packet's window for it.
verify.py still compares and records every function above. Where another packet
registers one, it requires that window to have the same extent and to match #115
outside its relocations, and adds no second window.
This packet registers 0x2301750 and 0x594b380.
