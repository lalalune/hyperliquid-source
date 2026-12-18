# Which three buffers are released before the next row?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at 0x51fe805 and 0x51fe751 pass stack offsets +96 and +16
to 0x51aee30 and 0x51b8840. Each loop keeps R12 at row+112.
The three capacities are read at R12 minus 56, 32 and 8, giving
row offsets 56, 80 and 104. Each nonzero capacity reaches a
separate call through R13. The final release multiplies by 320
with a shift by six followed by a fivefold LEA.

The String fields represent the three allocation descriptors.
The surrounding seven and twenty-four words are opaque.

Replay checks the caller arguments and both allocator references.
Only 2 complete FDEs count, 318/334 raw and 318/318 outside
4 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-vec-three-buffer/verify.py
    PYTHONPATH=tests python3 -m unittest test_vec_three_buffer_115
