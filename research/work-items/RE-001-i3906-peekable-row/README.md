# Why does the cached row have a different capacity test?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x3549ce0 and 0x3549d2f the same caller passes RSP+0xa0 to
0x34aaf90. The destructor has three stages.

1. The pointers at +72 and +88 bound the unconsumed rows. Their
   difference divided by 64 gives the count. Each row tests the word
   at +24 against the high bit alone and then zero. Otherwise it
   releases the pointer at +32 for capacity times 16 bytes.
2. The outer buffer at +64 uses capacity at +80 times 64 bytes.
3. The cached row at the base also has a vector at +24. Here the
   comparison constant increases by three. Signed JL skips all three
   words from 0x8000000000000000 through 0x8000000000000002. Zero
   separately skips an empty allocation.

A Peekable over a vector iterator explains the asymmetry. Its cache
adds two Option layers to a row that already contains an optional vector.
Adding one more layer inside the row preserves the extent but changes
non-relocation bytes 22, 80 and 133, including the loop branch opcode.
Other layout-equivalent owners remain possible. Inspect the caller's
cache writes to distinguish the two outer empty states.

Static comparison of one complete FDE against the Rust object gives
167/179 raw and 167/167 outside three references to 0x64df4a0, resolved
to 0x635de30. Each one-bit mutation either breaks the comparison or
changes a reference. No execution of the captured node.

Replay from the repository root with Capstone, the pinned FDE index
and Rust 1.95.0 for x86_64-unknown-linux-gnu

    python3 research/work-items/RE-001-i3906-peekable-row/verify.py
    PYTHONPATH=tests python3 -m unittest test_peekable_row_115
