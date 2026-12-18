# How does tag 2 move both capacities?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3016640 a full word equal to 3 at +8 selects error dispatch.
Otherwise a low dword equal to 2 sets BL. Shifting EBX by three
adds eight bytes to both capacity/pointer pairs. The base pairs
are +56/+64 and +96/+104. The first capacity scales by eight,
the optional second by 32. Both callers use the same stack
argument sequence +752, +752 and +80.

Replay checks six calls, seven table entries and four relocations.
Only the complete parent FDE counts, 155/169 raw and 153/153 outside
fields. Static only. The row types and original tag names remain open.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-indexed-pair/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_indexed_pair_115
