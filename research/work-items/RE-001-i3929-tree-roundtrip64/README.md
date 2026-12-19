# Tree and vector collection for 64-byte rows

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc.

Run `python3 research/work-items/RE-001-i3929-tree-roundtrip64/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Compile one construction from the
[row library](../RE-002-node115-alloc-p03-row-layouts/) and a separate
ThinLTO consumer with jem_abi. The paired map types model the layout.

0x4dc6230 calls 0x5ba10e0 at 0x4dc62d3 and 0x516aa80 at 0x4dc6364.
A second caller at 0x4de4058 confirms the vector collector. The tree
constructor allocates a 720-byte node and sorts via 0x64ebab0 to
0x4f3df30. The collector uses 64-byte rows and indexes 56-byte values.
Its calls at 0x5ba133c, 0x5ba1358 and 0x5ba138d land on 0x5255110,
which uses the same value stride and helpers 0x51e62a0 and 0x51c68d0.

Only those three complete functions count. 1119/1247 raw, 1107/1107
fixed. Check all 35 placements and one flipped bit per byte.
