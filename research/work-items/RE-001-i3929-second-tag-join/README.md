# What happens when the first buffer needs no release?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Twelve direct calls reach 0x36d6d40, 0x3d03a40 and
0x3f349c0. At +42 a tag of two and at +51 a zero
capacity both jump to +74. This is also where the first
release rejoins after restoring the base.

A four byte test at offset 32 gates the second buffer,
whose capacity and pointer are at +40 and +48. Only
the dynamic arm at +106 bypasses both field tests
among the active outer cases. The [probe](probe.rs)
uses two adjacent tagged strings. Their contents and
the meaning of the variants remain unknown. Next trace
the writers of the independent tags.

Run python3 research/work-items/RE-001-i3929-second-tag-join/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 639/699 raw, 639/639 fixed, 15 placements
and 699 mutations. No captured code runs.

Registry note (2026-12-23). RE-001-node115-p06-rayon-jobresult-drop registered all
three drops first, so merge 3221dddd96 dropped this packet's windows.
verify.py still compares and records every function above. Where another packet
registers one, it requires that window to have the same extent and to match #115
outside its relocations, and adds no second window.
This packet registers none.
