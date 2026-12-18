# Which allocations use sixteen-byte elements?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x300acc0 and 0x301cd90 the leading high-bit sentinel routes
to the error decoder. On the other path the three capacities at
0, 24 and 48 all shift left four bits before release. Each pointer
follows the corresponding capacity by eight bytes. The error buffer
at +16 uses an unscaled capacity even though it shares the allocator.

The replay checks eight caller sites, fourteen signed table entries
and twelve relocation targets. Only the two complete FDEs count,
249/294 raw and 246/246 outside fields. The pair of machine words
models element size. Original types and runtime behavior remain open.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-triple-vectors/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_triple_vectors_115
