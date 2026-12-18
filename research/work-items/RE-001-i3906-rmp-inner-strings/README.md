# Does the outer allocation agree with the inner loop stride?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x30090a0 the inner pointer advances by 64 and the final release
shifts the outer capacity left by six. At 0x300cf20 the corresponding
values are 32 and five. Each iteration reads capacity eight bytes
before the pointer and skips the call through R13 when it is zero.
Both the R13 load and final tail reference slot 0x64df4a0.

The String field models the observed layout. The actual element
types and runtime reachability are unknown. Replay checks six stack
calls and fourteen signed table entries. Only two complete FDEs
count, 330/360 raw and 328/328 outside eight fields. Static only.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-inner-strings/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_inner_strings_115
