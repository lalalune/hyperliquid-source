# Which Arc releases need an eight-byte prefix before the payload?

RE-001 / #3906 / foundation / rust-alloc. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [field deallocation analysis](../RE-001-node115-lu-free-dealloc/README.md)
describes the normal release at 0x5a8c9f0. The [counter analysis](../RE-001-node115-counter-owners/README.md)
reconstructed 0x5a8e750 without registration. This comparison tests
both complete 100-byte FDEs with the same Rust build, including their
landing pads, and separates calls from tail transfers.

| Slot | Slow path | Payload passed to | Allocation | Calls | Tail site |
|---|---|---|---:|---:|---|
| 0x64e7270 | 0x5a8c9f0 | +16 to 0x5a50a10 | 2944 | 27 | 0x5a5a239 |
| 0x64e72d8 | 0x5a8e750 | +24 to 0x5a59fb0 | 536 | 5 | 0x5a4c169 |

For each slot, scan the pinned image for RIP-relative indirect transfers
and decode from the enclosing FDE start. All 34 sites have an atomic
decrement followed by JNE past the transfer. At 0x5a5a239 the final
jump adds a site beyond the 27 calls. This census excludes register
indirection and sites outside indexed functions.

The small owner puts a byte and alignment padding before a 512-byte
payload. The large owner has a 2928-byte payload immediately after the
two counts. Both check the weak sentinel and decrement the count at
+8 on normal return and unwind. Both release through 0x64df4a0, which
resolves to 0x635de30. The exceptional path resumes at 0x63f0a50.

Swapping the models changes only offsets 10, 30, 31, 77 and 78 outside
the relocation fields. These encode the payload displacement and both
size immediates. Flipping one bit per byte breaks comparison at 168
positions and changes a resolved operand at the other 32. Totals are
174/200 raw and 168/168 outside eight fields.

The probe's out-of-line Drop holds the call boundary. The inner types
and helper implementations are not inferred or credited. Next trace
the constructor stores for the large owner. Static analysis only.

Replay with Capstone, Rust 1.95.0 for x86_64-unknown-linux-gnu and the
node #115 FDE index from repository root

    python3 research/work-items/RE-001-i3906-arc-release-pair/verify.py
    PYTHONPATH=tests python3 -m unittest test_arc_release_pair_115
