# What do the two unassigned row destructor matches release?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [ABCI drain analysis](../RE-009-abci-row-drain/README.md)
excluded 0x4c29b40 and 0x57d7290 because they did not have its
selected bridge edges. The present comparison establishes only
the generic allocation layout. It makes no ABCI attribution.

The callers at 0x4c6fade and 0x57ee9cb pass RSP+128 and RBX
respectively. Both bodies load the embedded vector pointer at +32
and length at +40. Capacity is at +24 with no optional sentinel
guard. Within each 144-byte row the pointer is at +40. The two
allocator edges use the same relative slot at 0x64df4a0.

Replay checks the caller arguments and both allocator references.
Only 2 complete FDEs count, 242/256 raw and 240/240 outside
4 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-embedded-144/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_embedded_144_115
