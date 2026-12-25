# When does the converter initialize the output payload?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The relative entry at 0x64e7b98 selects 0x4302190. It calls
through 0x64e0b88 with a stack destination. Input byte 1 takes
the pointer at input+8 and invokes the first callback through
its table. Only output tag 187 is stored on this path.

Other inputs copy 20 bytes from input+1 to output+2 and set
tag 418. A Rust enum with a 16-bit discriminant reproduces
both paths. The model assumes valid callback storage on tag 1
and initialized bytes on the copy path. Neither the callback's
effect nor the semantic names of the variants are established.

Run python3 research/work-items/RE-001-i3929-tagged-copy-or-release/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 70/74 raw, 70/70 fixed, 1 placement
and 74 mutations. No captured code runs.
