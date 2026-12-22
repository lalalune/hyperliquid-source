# Does the same helper own both callback paths?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The tag at +16 in 0x5a8e230 selects a word buffer at +40
or +48. Each is followed 24 bytes later by the argument to
0x5249e80. Only the zero branch releases a separate byte
buffer at +104 before this pair and reads a callback at
+152 afterward. Unwinding from the helper on that branch
also loads the callback from +152.

The probe assumes valid active fields and defers that read
until cleanup. A pointer-sized guard models the callback
without copying its value before the helper. The outer
release stays at 176 bytes. Trace writes at +152 to learn
who installs the callback.

Run python3 research/work-items/RE-001-i3929-shifted-pair-callback/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 204/233 raw, 197/197 fixed, 9 placements
and 233 mutations. No captured code runs.
