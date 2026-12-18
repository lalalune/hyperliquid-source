# What is cleaned up if the callback unwinds?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x30013c0 the ordinary path loads the table at +64 and calls
slot +32 with the address at +88 and words from +72 and +80.
The normal tail passes +800 to 0x3025f60. The exception table
at 0x297a70 maps the range beginning at +70 to the landing pad
at +134. It calls the same child with the same +800 address
before resuming. A second failure routes to +160.

Replay checks the child hash, three caller arguments and seven
table entries. Only the parent FDE counts, 141/166 raw and 138/138
outside seven fields. Static only. The runtime callback target,
original types and final field extent remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-callback-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_callback_unwind_115
