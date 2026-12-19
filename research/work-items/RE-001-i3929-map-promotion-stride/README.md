# RE-001 #3929 · BTreeMap promotion with 48-byte rows

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-alloc. Reuse the downstream FromIterator compiler
section in [the cross-crate control](../RE-001-node115-l1map-oracle-entries/).
The single-crate comparison was a byte short. The downstream section
has a GOTPCREL sort field at +364. Bind the slot to 0x36f0d60.

At 0x3cc855f the caller passes adjacent stack regions for output and
input. The count in r15 distinguishes empty, singleton, 2 through 20
and at least 21 rows. The last two paths sort and converge on the
same allocation path as a singleton. Empty input skips allocation.

| Site | Use | Calculation |
| --- | --- | --- |
| 0x387e7fc | End pointer | Triple then shift by four |
| 0x387e86b | Empty release | Shift by four then triple |
| 0x387e8e7 | Unwind release | Shift by four then triple |
| 0x4370029 | Small sort | Triple then shift by four |
| 0x36f0daa | Large sort scratch | Shift by four then triple |

A separate check relates the 4096-byte stack reservation in the
large sort to the capacity of 85 rows and first spill size of 86.
This threshold applies to the scratch count. The caller selects the
large sort at 21 input rows. Width alone cannot identify a Rust type.

Credit only 0x387e760..0x387e902. All 382 stable bytes and 384 of 418
raw bytes match. Resolve nine fields and four distinct dynamic slots.
Flip one bit per byte and require a comparison or binding failure.
Static replay only.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-map-promotion-stride
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_map_promotion_stride_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
