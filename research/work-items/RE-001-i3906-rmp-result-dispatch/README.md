# RE-001 #3906 — Conditional tails in MessagePack result cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Which success drop belongs to each 69-byte function? The first rel32
is the displacement of a conditional jump. The verifier resolves it
against a registered full body and checks independent calls from the
same reader. All other conditional jumps stay local.

| FDE | Reader | Success | Direct calls | Table | Raw |
|---|---|---|---|---|---|
| 0x188bb30 | 0x191f8e0 | 0x187b3e0 | 2 | 0x4ae65c | 54 |
| 0x188bb80 | 0x1925700 | 0x187b4b0 | 2 | 0x4ae678 | 54 |
| 0x1899500 | 0x1a24370 | 0x1892760 | 3 | 0x4afb08 | 55 |
| 0x189ad80 | 0x194fc40 | 0x1892760 | 2 | 0x4afdc4 | 55 |
| 0x4860460 | 0x4ab2f30 | 0x4850090 | 2 | 0x7f44d8 | 54 |
| 0x48604b0 | 0x4b17350 | 0x4850160 | 2 | 0x7f44f4 | 54 |
| 0x486da50 | 0x4a038d0 | 0x4867020 | 3 | 0x7f5930 | 55 |
| 0x486f150 | 0x4a01350 | 0x4867020 | 2 | 0x7f5bd0 | 55 |

In each group of four, the first pair subtracts the word at +24 from zero and takes JNO to
success. Overflow selects the error at +32. The second pair takes JNE
to success unless the first dword is 135, selecting the error at +8.
Each reader passes three stack addresses, including repeated slots.
The seven compiler table offsets select +38 for IO (0x189e140 or 0x48722a0),
+68 for return or +47 for byte disposal through 0x64df4a0.
No table or child credit. Concrete payload types remain open.

Building both entry points together outlines error disposal into a
shared function. The verifier builds the two configurations separately
with Rust 1.95.0 x86_64-unknown-linux-gnu, ThinLTO, opt 3, two codegen
units and inline threshold 225. Static replay checks 436/552 raw,
424/424 outside 32 fields, 56 table entries and a mutation at
each byte. No captured code runs. With Capstone 5.0.7 and the pinned
index, run from the root

    python3 research/work-items/RE-001-i3906-rmp-result-dispatch/verify.py
    python3 -m unittest discover -s tests -p test_rmp_result_dispatch_115.py
