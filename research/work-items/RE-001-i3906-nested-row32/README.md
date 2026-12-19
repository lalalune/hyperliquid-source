# Which stride survives the nested map unwind?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Calls at 0x4f30c77 and 0x4f36ea5 reach the same vector drop
0x5b4fa60. The first caller frees 56 bytes per outer row on both
exits, at function offsets 24 and 66. The drop advances by 56
while reading the inner map at offset 24 in each row.

The deque arm multiplies capacity by 32 with a shift at +182.
The tree arm calls 0x51dcbd0. If the drain unwinds, remaining
rows are dropped through 0x5b15900. This 155-byte helper matches
outside both fields and independently reaches the same sized
deallocator and tree step. The tree step is already registered.
Its full body is not reproduced by this build.

The probe adapts the [nested map harness](../RE-001-node115-foundation-nested-row-cleanup).
With a 16-byte inner element the only unmasked differences are
byte 185 in the loop and byte 90 in the remaining-row drop.
The 20-byte outer key, padding and inner types are representatives.
The application types remain unidentified.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu,
Capstone and the indexed binary.

    python3 research/work-items/RE-001-i3906-nested-row32/verify.py
    PYTHONPATH=tests python3 -m unittest test_nested_row32_115

Only the complete 308-byte vector drop is registered. It has
291 raw equal bytes and 288/288 equal outside five fields.
The verifier checks every destination and all 308 mutations.
