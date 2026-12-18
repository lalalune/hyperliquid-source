# RE-001 #3906 — Four row scales in 235-byte iterator drops

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The same FDE extent hides two outer tests, different capacity offsets
and four vector scales. Each tree arm constructs an owning iterator
and calls dying_next at +214 until the returned first word is zero.

| FDE | Capacity | Row bytes | Scale derivation | Iterator |
|---|---|---|---|---|
| 0x3012550 | +8 | 12 | 4 times 3 | 0x390feb0 |
| 0x3018560 | +8 | 22 | 1 + 4 times 5 + 1 | 0x390e8f0 |
| 0x3006f50 / 0x3014530 | +8 | 41 | 1 + 8 times 5 | 0x3909130 |
| 0x300b150 / 0x300f600 | +16 | 48 | 16 times 3 | 0x3904b80 |

The final pair selects error for dword 2. The others use nonzero first
byte. All dispatch errors at +8 and pass +16 to 0x3025e80 for inner
tags 0 and 1. The 48-byte case places the error byte-release block
after the vector path, changing its signed table offsets. WIDTH selects
the list scale and the tag configuration selects the explicit dword test.
Byte arrays model layout. Actual keys and values remain unknown.

Static replay checks 18 caller arguments, 42 table entries, registered
child digests and one mutation at each byte. Six complete functions
match 1303/1410 raw and 1290/1290 outside 30 fields. No table or child
credit. No captured code runs. With Capstone 5.0.7, the pinned index
and Rust 1.95.0 x86_64-unknown-linux-gnu, run from the root

    python3 research/work-items/RE-001-i3906-rmp-iterator-widths/verify.py
    python3 -m unittest discover -s tests -p test_rmp_iterator_widths_115.py
