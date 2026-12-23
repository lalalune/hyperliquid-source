# Which saved tags still require cleanup after the cursor drops?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Entry | Cursor target | Item target | Cursor offset | Tag location | Last active tag |
| --- | --- | --- | --- | --- | --- |
| 0x1c5cfb0 | 0x282b3d0 | 0x1c56b50 | 272 | 0 | 134 |
| 0x34abea0 | 0x3d63e10 | 0x34a63a0 | 272 | 0 | 134 |
| 0x4c325d0 | 0x59d1f30 | 0x4c2c400 | 272 | 0 | 134 |
| 0x1c57de0 | 0x2824fc0 | 0x1c5b680 | 208 | 24 | 2 |
| 0x34a74b0 | 0x3d62400 | 0x34aa630 | 208 | 24 | 2 |
| 0x4c2d500 | 0x59d4c30 | 0x4c30c00 | 208 | 24 | 2 |

Each wrapper calls its cursor at +14. The unsigned comparison
at +19 repeats at +53 or +55 after unwind. Active tags tail
jump on success and call the same item target on failure.
The two compiler bodies are shared by size. Each placement
has its own checked caller and two distinct cleanup targets.

The [probe](probe.rs) keeps the prefix inside the guarded
record so both comparisons address the same tag. A cold hint
on normal item release reproduces the branch direction.
Cursor and item functions are external boundaries. Tag
meanings remain open. Next trace saved tag construction.

Run python3 research/work-items/RE-001-i3929-saved-tag-bounds/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 408/510 raw, 390/390 fixed, 30 placements
and 510 mutations. No captured code runs.

Registry note (2026-12-23). Other packets registered all six wrappers first, so
merge 3dea8b6e81 dropped this packet's windows. The owners are
RE-001-foundation-global-vote-iterator (0x1c5cfb0),
RE-001-node115-rust-core-p02-drops (0x34abea0, 0x4c325d0) and
RE-002-node115-vendored-p05-l1map-callees (0x1c57de0, 0x34a74b0, 0x4c2d500).
verify.py still compares and records every function above. Where another packet
registers one, it requires that window to have the same extent and to match #115
outside its relocations, and adds no second window.
This packet registers none.
