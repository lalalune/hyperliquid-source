# Which tag selects the shared error decoder?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3003080 and 0x300d070 an aligned 16-byte load at +0 or +16
is compared bytewise with u128 value 5 at 0x4507f0. The compiler
constant section contains the same 16 bytes. A full 0xffff mask
selects the error tag immediately after that field. Otherwise the
external JNE goes to 0x30274e0 or 0x3031300 respectively. Each
child reads the low word at the corresponding offset.

The verifier resolves the JNE through its relocation separately
from local branches. Six stack calls and fourteen signed table
entries constrain both matches. Only two complete FDEs count,
133/169 raw and 129/129 outside ten fields. Static only. The child
bodies and original Rust types are unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-wide-tags/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_wide_tags_115
