# RE-001 #3906 — Resetting a small map after disposal

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Reset FDE | Caller and offset | Tree drop | LSDA | Raw |
|---|---|---|---|---|
| 0x2db0a10 | 0x28cd7a0 +0xf30 in R12 | 0x2474870 | 0x281488 | 86/98 |
| 0x4dc08e0 | 0x538cd30 +0xf30 or 0x5397b50 +0x1aa0 in R13 | 0x5246ec0 | 0x378320 | 87/98 |

The offsets apply to the object register. Each caller first passes a
field 248 bytes earlier to 0x2db0900 or 0x4dc0ac0. The reset tests
capacity by negation. Overflow selects the tree at +8. Both tree
targets already have 845-byte registrations checked by digest.
Zero skips vector release. Other capacities scale by 32 for slot
0x64df4a0 resolving to 0x635de30.

The distinguishing operation is assignment. Identical 22-byte writes
at +44 and +68 install words [0,4,0,0] before return or resume at
0x63f0a50. The tree call at +19 is protected by a five-byte LSDA range
with landing pad +68. The Rust model uses aligned u32 arrays. Actual
key and value identities remain open. Only the two reset bodies count.

Replay verifies 173/196 raw, 172/172 outside six resolved fields and
a mutation at every byte. No node code runs. From the root with the
pinned index, Capstone 5.0.7 and Rust 1.95.0 x86_64-unknown-linux-gnu
(ThinLTO, opt 3, four codegen units, inline threshold 225), run

    python3 research/work-items/RE-001-i3906-smallmap-reset/verify.py
    python3 -m unittest discover -s tests -p test_smallmap_reset_115.py
