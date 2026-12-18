# What is the size of the boxed success payload?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3001f10 tag 9 calls 0x3007980 on the pointer at +8. Normal
cleanup and the landing pad both pass 0x27a8 (10152) to the sized
release slot. The LSDA at 0x297b30 maps the range starting at +16
of length eight to +109. The second release resumes unwinding.

Caller 0x3266520 supplies independent evidence. Both 0x32666e6
and 0x32670bc use slot 0x64df480 with the same size. At 0x32677bb
and 0x32677d0 the argument pair is 8 and 10152. A box containing
1269 machine words reproduces the size and alignment. Its original
type and child semantics remain unknown.

Three stack calls and seven table entries are checked. Only the
complete parent FDE counts, 115/136 raw and 112/112 outside six
fields. Static only.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-box-size/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_box_size_115
