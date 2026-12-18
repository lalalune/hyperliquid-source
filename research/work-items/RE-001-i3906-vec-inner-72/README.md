# Why are there two different size products?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3d8c2e0 and 0x44e0770 the loop advances by 80 bytes.
Each nonempty inner vector shifts capacity by three and multiplies
by nine with LEA, releasing 72 bytes per element. The final release
shifts by four and multiplies by five, recovering the 80-byte step.
Both the R13 load and the final indirect jump resolve to 0x64df4a0.

The direct calls at 0x3d73cad and 0x44778e2 use distinct stack
arguments +152 and +256. A nine-word element and seven extra words
per row model these sizes. No caller bytes are credited.

Replay checks the caller arguments and both allocator references.
Only 2 complete FDEs count, 248/264 raw and 248/248 outside
4 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-inner-72/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_inner_72_115
