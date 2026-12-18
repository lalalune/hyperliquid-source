# Which path uses the full dword tag 134?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3021a40 the full four-byte comparison selects the error tag
at +8. Otherwise the front field goes to 0x302c170. Both the ordinary
tail and the landing pad pass the field at +240 to 0x300e7e0.
The LSDA at 0x299734 maps the first protected range at +54 to +120
and a second failure to +146. The probe models the offset only.
Neither child body is credited.

Replay checks 3 stack calls and 7 signed table entries.
Only 1 complete FDE counts, 124/152 raw and 120/120 outside
8 relocation fields. Static only. Original types and runtime behavior
remain unresolved.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-tag134/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_tag134_115
