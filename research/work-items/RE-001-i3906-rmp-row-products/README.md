# Which products explain these two 184-byte bodies?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3006d30 the inner pointer advances 24 bytes and the release
size uses a shift by three followed by a tripling LEA. At 0x30108f0
the pointer advances 56 bytes and an IMUL multiplies capacity by 56.
The second model places three words before the vector, moving the
capacity from +8 to +32. The first two table entries enter the error
path at +101 and +47 respectively.

Replay checks six stack calls, fourteen table entries and the slot
used to load R13 for the inner release. Only the two complete FDEs
count, 338/368 raw and 336/336 outside eight fields. Static only.
The original element type and prefix semantics remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-row-products/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_row_products_115
