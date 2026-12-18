# Which row tags skip the buffer release?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3d94b30 R12 starts at row+16. The unsigned comparison reads
the tag sixteen bytes behind R12. Values below four branch to +48
and advance the row without consulting its capacity. Other values
read the capacity at +8 and release the pointer at +16 only if
the capacity is nonzero. The final size product is 48 bytes per row, implemented as a shift by four and tripling.

The direct call at 0x3d7233f passes RSP+8. The model uses an
explicitly guarded field to keep the byte comparison in memory.
The tag names and the actual allocation contents are unknown.

Replay checks the caller arguments and both allocator references.
Only 1 complete FDE counts, 124/132 raw and 124/124 outside
2 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-tagged-buffer/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_tagged_buffer_115
