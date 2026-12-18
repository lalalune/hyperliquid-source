# Do the two tail arguments shift together?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3010f40 the ordinary path releases buffers at +0 and +24,
then hands +56 to 0x392f8e0. At 0x301e7e0 these offsets become
+8, +32 and +64. The error path shifts in parallel, adding +16 or
+24 to the input before jumping to 0x3025e80. A leading word in
the second layout explains the offsets and the extra byte in
the first load.

Replay checks six stack calls, fourteen signed table entries and
twelve relocation targets. Only the two complete FDEs count,
228/271 raw and 223/223 outside fields. The child hash pins its
identity. Tail extent, original types and runtime behavior remain open.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-shifted-tail/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_shifted_tail_115
