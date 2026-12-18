# Does a null callback table select error cleanup?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3006ef0 the leading null pointer selects error dispatch at +29.
At 0x3008d20 a separate byte flag selects error dispatch. A null
pointer at +48 on the other path returns immediately at +91.
Both non-null paths load the callback from table+32 and pass the
address three words beyond the pointer with two intervening words.

The replay pins six stack arguments, fourteen signed table entries
and the null branch destinations. Only the two complete FDEs count,
156/178 raw and 154/154 outside six relocation fields. Static only.
The concrete callback and original types remain unknown.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-null-dispatch/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_null_dispatch_115
