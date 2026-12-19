# Two readers, one tree step and separate unwind paths

RE-001 / #3906, foundation, rust-alloc, Linux x86-64 node 115.
RE-001-node115-nested-user-map-readers identifies the readers and
their cleanup edges. This checks the complete vector drops they reach.
The probe follows RE-001-node115-foundation-nested-row-cleanup
and RE-001-i3906-nested-row32 with a different inner entry layout.

| Witness calls | Vector drop | Remaining row |
| --- | --- | --- |
| 0x4db283b, 0x4df2a87 | 0x5b4b5d0 | 0x5b17f80 |
| 0x4db6d2b, 0x4df1fe7 | 0x5b4fdb0 | 0x5b17080 |

The two 308-byte functions differ at 12 bytes, all within displacements.
At +285 their calls resolve to different 155-byte drops. Each of those
matches the compiler's residual row destructor outside its two fields,
which reach allocator slot 0x64df4a0 and tree step 0x51e78c0.
Swapping the row targets would pass a masked comparison and fail the
destination check. Both vector drops use that same allocator and step
at +190 and +231, resume at 0x63f0a50 (+298) and use cleanup panic
slot 0x64df4c0 (+304). Existing row and tree records are excluded.
The probe does not establish a complete tree step match or type identity.

A representative 20-byte key and map occupy 56 bytes. Changing the
inner key/value pair from 112 to 120 bytes changes the multiply immediate
at +185 in each vector and +90 in each row. The verifier flips a bit
at every vector byte and requires comparison or edge rejection.
Only the two vector FDEs count, 582/616 raw and 576/576 outside fields.

From the repository root with Rust 1.95.0, Linux x86-64 target,
Capstone and pinned node inputs, run

    python3 research/work-items/RE-001-i3906-dual-row112/verify.py
    PYTHONPATH=tests python3 -m unittest test_dual_row112_115
