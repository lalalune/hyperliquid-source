# Which field survives a failing first drop?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3017d50 the sentinel check reads +176. The ordinary path saves
the address of that same field before calling 0x302eba0 on the front.
At +78 it jumps to 0x302d670 with the saved address. If the first
drop unwinds, the landing pad at +119 calls the same target at +125
and resumes unwinding. The LSDA at 0x298c80 covers the first call
and routes a second failure to +138.

Replay checks three caller sites, seven signed table entries, both
child hashes and the panic slot. Only the complete parent FDE counts,
118/144 raw and 112/112 outside eight fields. The model establishes
the field offset. Its extent and original types remain unknown.
Static only.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-back-field/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_back_field_115
