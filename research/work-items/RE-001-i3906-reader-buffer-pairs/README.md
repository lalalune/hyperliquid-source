# RE-001 · Paired readers with two owned buffers

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [boxed error path](../RE-001-i3906-reader-error-slots/README.md)
also occurs with two inlined releases on success. In each pair below,
both callers pass the same sequence of stack offsets at identical
relative call sites. The verifier decodes all 36 calls from FDE starts.

| Cleanup | Caller pair | RSP offsets in call order | Vector offsets |
|---|---|---|---|
| 0x3f27250 | 0x3fe29b0, 0x4068410 | 384,696,128,696 | 48,88 |
| 0x3f284a0 | 0x408fc50, 0x40f9950 | 608,808,608,808 | 48,88 |
| 0x3f2adf0 | 0x4086e20, 0x40bf270 | 456,856,456,856 | 48,88 |
| 0x3f27190 | 0x4025960, 0x409a820 | 688,1104,192,1104 | 80,120 |
| 0x3f2dcd0 | 0x3f60f20, 0x3f6ae40 | 240,240 | 56,96 |

The first capacity scales by eight. The second skips zero and the
optional sentinel, then scales by 32. Moving its pointer to +128
requires a longer displacement and shifts the protected I/O call
from +120 to +123. The corresponding pads move from +148 to +151.
The last layout instead moves the tag to +8 and the box to +0.

Three unplaced sections occupy 528 bytes. The first serves three
distinct addresses. Five complete windows contribute 765/878 raw
and 758/758 outside thirty checked fields. No credit for the common
I/O helper. The source models ownership only. Row identities remain open.

Run from the repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index

    python3 research/work-items/RE-001-i3906-reader-buffer-pairs/verify.py
    python3 -m unittest discover -s tests -p test_reader_buffer_pairs_115.py

Each single-byte mutation changes an edge or breaks comparison.
The captured node is never executed.
