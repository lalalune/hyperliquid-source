# A map at +8 within a 56-byte row

RE-001 / #3906, foundation, rust-alloc, Linux x86-64 node 115.

RE-001-node115-l1map-payload-inserts already compares 0x5b502e0 in
its promotion trace. Its registration covers four inserts and dedup.
Here the complete vector drop receives its own byte record with a
separate build and two layout controls. The carrier and allocator
follow RE-001-i3906-nested-row32.

Both 0x4f2dbb7 and 0x4f3e345 call 0x5b502e0. In the first wrapper
both releases multiply by 56. This leaves the map position ambiguous.
Using eight leading bytes and two trailing words places the map at +8.
Moving it to +24 while preserving the stride changes five displacements
at +96, +108, +117, +121 and +181. The same control misses +3, +22,
+31, +35 and +86 in the 155-byte remaining-row destructor at 0x5b09d90.
Separately, shrinking inner entries from 32 to 16 bytes changes only
+185 and +90 respectively. Those tests distinguish location from stride.
The surrounding fields and concrete key and value types remain unknown.

The five compiler fields resolve to 0x64df4a0 (sized free slot),
0x51df460 (tree step), 0x5b09d90, 0x63f0a50 and 0x64df4c0 (panic slot).
The residual drop matches outside two fields and reaches the same free
slot and tree step. No tree body equivalence or callee coverage is
claimed. The 308-byte vector has 291 raw and 288/288 non-field bytes
equal. Every byte is mutation tested, including all displacements.

From repository root with Rust 1.95.0, the x86-64 Linux target,
Capstone and indexed inputs, run

    python3 research/work-items/RE-001-i3906-offset8/verify.py
    PYTHONPATH=tests python3 -m unittest test_offset8_115
