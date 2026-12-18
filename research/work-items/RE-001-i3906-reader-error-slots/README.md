# RE-001 · Three reader layouts share the boxed error path

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [delayed action reader](../RE-001-node115-foundation-json-delayed-action-rows/README.md)
and a [map sequence reader](../RE-001-map-pair-cleanup-37b5d20/README.md)
reach two versions of a 125-byte cleanup. A third uses a different
tag position. Each caller also calls its own success destructor and
the same nested I/O helper directly, independently checking both edges.

| Caller | Cleanup | Stack offsets | Tag | Success argument | Destination |
|---|---|---|---:|---:|---|
| 0x3fd7b40 | 0x3f1ddb0 | 760 and 1088, twice each | 0 | +16 | 0x3f3a380 |
| 0x3f79910 | 0x3f244f0 | 336 twice | 24 | +24 | 0x3f3bf00 |
| 0x3f578c0 | 0x3f2ce00 | 120 twice | 8 | +8 | 0x3f41200 |

Tag 2 selects the error box at +8 in the first row and +0 in the
others. Its inner tag 0 frees a byte slice and tag 1 calls 0x3f38b20.
All three LSDAs protect [70,75) with pad +98. The 40-byte box is
released on either exit. The model adapts the [nested error layout](../RE-010-i3919-signer-error-drop/README.md).
The success type is opaque. Its const parameter records the argument
offset. The external hook and the I/O helper receive no byte credit.

Three complete FDEs match 310/375 directly and 303/303 outside 18
compiler fields. Replay verifies all eight call sites, 14 independent
direct calls and every single-byte mutation. No captured code runs.

From the root with Rust 1.95.0 for x86_64-unknown-linux-gnu, Capstone
5.0.7 and the pinned FDE index, run

    python3 research/work-items/RE-001-i3906-reader-error-slots/verify.py
    python3 -m unittest discover -s tests -p test_reader_error_slots_115.py
