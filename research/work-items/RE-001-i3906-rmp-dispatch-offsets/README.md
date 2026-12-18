# Where is the callback stored on the non-error path?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3001720 and 0x3005000 the table pointer is at +64. At 0x3033ad0
it is at +16. The following two words feed RSI and RDX, while RDI
advances past all three words. The indirect tail reads table+32.
The probe models these offsets only. The concrete callback, original
types and runtime reachability are unknown.

Dword tag 2 instead reads an error tag at +8. The seven signed entries
in each table land at offsets 31, 31, 83, 83, 83, 62 and 62.
The replay checks nine caller arguments and nine relocation fields.
Only the three complete 84-byte FDEs count, with 218/252 raw bytes
and 216/216 outside fields. Static only.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-dispatch-offsets/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_dispatch_offsets_115
