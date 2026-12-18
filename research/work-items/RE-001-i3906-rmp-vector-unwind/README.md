# RE-001 #3906 — MessagePack row destruction during unwind

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Does exceptional cleanup continue with the same element projection and
stride as normal disposal? These are the complete reader result drops
in the two IO families (0x189e140 and 0x48722a0 respectively).

| Stride | Payload offset | Vector offset | FDE pair | Element call pair |
|---|---|---|---|---|
| 328 | 16 | 8 | 0x18835a0 / 0x4857ff0 | 0x2309b80 / 0x5b1d0f0 |
| 328 | 16 | 24 | 0x188a7a0 / 0x485f070 | same |
| 352 | 16 | 8 | 0x188c500 / 0x4860e30 | 0x23001a0 / 0x5b11010 |
| 352 | 16 | 32 | 0x1895910 / 0x4869f70 | same |
| 512 | 0 | 8 | 0x1883f50 / 0x4858950 | 0x230c6f0 / 0x5b1fa30 |
| 1296 | 0 | 8 | 0x1886f90 / 0x485b7c0 | 0x230f810 / 0x5b23800 |

The plain result uses tag 9 for success. The prefixed cases use outer
tag zero, with error data at +8. Each iteration computes the next
address before calling payload drop. The landing pad continues there,
calling the same child for remaining rows before releasing nonzero
capacity through 0x64df4a0 and resuming at 0x63f0a50. A second exception
reaches slot 0x64df4c0 resolving to 0x1680cab. Payload types and the
meaning of prefix words remain open. No table or child coverage.

Six static Rust builds check 36 stack arguments, 84 signed table
entries, both loop strides, LSDA paths and one mutation per byte.
Totals are 2906/3262 raw and 2878/2878 outside 96 compiler fields.
No captured code runs. With the pinned index, Capstone 5.0.7 and
Rust 1.95.0 x86_64-unknown-linux-gnu, run from the root

    python3 research/work-items/RE-001-i3906-rmp-vector-unwind/verify.py
    python3 -m unittest discover -s tests -p test_rmp_vector_unwind_115.py
