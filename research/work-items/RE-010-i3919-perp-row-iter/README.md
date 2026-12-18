# RE-010 · Where the two 648-byte row layouts diverge

Exchange / rust-alloc, #3919. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [exchange map callers](../RE-010-i3919-perp-map-unwind/README.md)
also pass the same stack offsets to a different pair of destructors.
The slot address alone cannot identify the active type. These calls
select between consuming a ring and walking a tree. Both wrappers
release 40-byte rows and protect the ring call with a pad at +74.

| Cleanup calls | Outer | Ring | Tree |
|---|---|---|---|
| 0x2bf888b (RSP+0xd0) | 0x2c8e4d0 | 0x24fd660 | 0x2483810 |
| 0x54d556e and 0x54db22f (RSP+0x570) | 0x5629d60 | 0x5858630 | 0x5251620 |

Each row holds a vector of 648-byte entries. Adapting the
[staged entry](../RE-010-i3919-staged-entries/README.md) model requires
a 48-byte prefix, two 288-byte halves and a 24-byte suffix.
Within each half the optional vector at +136 drops before the tagged
slot at +0. Tag 2 skips that slot. Other tags consult capacity at +40.
The lower build releases only positive signed capacities. The upper
build checks the optional sentinel and zero separately. These choices
agree for valid nonempty capacities. The precise source types remain open.

Switching models preserves the 113-byte outer body but grows the
ring by 48 bytes and the tree by 16. Neither inner body can substitute
for its peer. The two 938-byte tree steps already have records and
are excluded. Six complete FDEs match 2,480/2,554 raw and 2,474/2,474
outside twenty checked fields.

Run from the repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index

    python3 research/work-items/RE-010-i3919-perp-row-iter/verify.py
    python3 -m unittest discover -s tests -p test_perp_row_iter_115.py

Both models compile separately as probe.rs with eight codegen units.
Each byte mutation must change a destination or fail comparison.
No captured code executes.
