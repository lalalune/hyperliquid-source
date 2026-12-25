# Why does one additional prefix word cost only three code bytes?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at 0x3b8f790 +481 and 0x3f11b70 +442 reach
0x3d02130 and 0x3f335d0. The selector moves from +120
to +128, crossing the signed byte displacement boundary.
Both versions already need wide offsets for the payloads.

Selector one passes two fields 24 bytes apart to 0x37bda40.
The second also runs if the first unwinds. The dynamic arm
uses the same initial payload position and the adjacent
table pointer. The [probe](probe.rs) varies only prefix
length and keeps the paired fields opaque. Next check
which constructor writes the extra word.

Run python3 research/work-items/RE-001-i3929-paired-box-offsets/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Both cold inlining thresholds are 450.
[Records](records.json) show 377/441 raw, 377/377 fixed, 16 placements
and 441 mutations. No captured code runs.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-6): the registered windows of this packet are core::ptr::drop_in_place glue (of probe stand-in types), so verify.py now writes dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core, RE-002-node115-alloc-owner-corrections-4). verify.py --emit was rerun: only the shard tag changed; records, bodies and offline.log are byte-identical.
