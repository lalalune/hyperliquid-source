# Which four capacities are released?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The 160-byte bodies at 0x3003d20 and 0x300ac20 read capacities at
0, 24, 48 and 72. At 0x3009ca0 the reads move to 0, 32, 64 and 88.
Each pointer follows its capacity by eight bytes. Two intervening
words in a C-layout Rust struct explain all six displacement changes.
Their meanings and the original buffer types are unresolved.

The leading high-bit sentinel selects the error path with a separate
capacity at +16. Replay checks the five allocator references per body,
nine caller arguments and 21 signed table entries. Only three full
FDEs count, 399/480 raw and 396/396 outside 21 fields. Static only.

Run at repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu
and Capstone 5.0.7

    python3 research/work-items/RE-001-i3906-rmp-four-buffers/verify.py
    PYTHONPATH=tests python3 -m unittest test_rmp_four_buffers_115
