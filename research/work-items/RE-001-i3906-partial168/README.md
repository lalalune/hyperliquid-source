# Partial array iterator cleanup at 0x239dc10

RE-001 / #3906, foundation, rust-core, node 115 Linux x86-64.

The same caller at 0x296de00 uses two different remaining ranges.
At 0x296e128 the base is r15 and the interval is [0,1).
At 0x296e149 the base is rsp+0xc8 and the interval is [1,[rsp]).
The helper subtracts the start from the end and returns on an empty
interval. Otherwise it indexes by 168, advances by 168 in the main
loop and advances by 168 again in cleanup after an unwind.

The one-element map/extend pattern follows RE-010-i3919-exchange-event-append.
Here Event is a layout witness with an opaque out-of-line destructor.
The element type and caller's application semantics are unknown.
Rebuilding with 152 bytes reproduces the registered sibling 0x239dc90
outside its fields. Against this target it misses exactly +31, +57 and
+88, the low immediate bytes of all three stride calculations.

The compiler references the same destructor at +65 and +96. Both target
calls resolve to the 226-byte FDE at 0x243aa10. Its body is outside the
claim. The last two references reach unwind resume 0x63f0a50 and panic
slot 0x64df4c0. The complete 119-byte helper matches 105 bytes raw and
103/103 outside the four displacement fields. Mutation checks cover
every byte including destination changes within the fields.

Run at repository root with Rust 1.95.0, the Linux x86-64 target,
Capstone and indexed inputs.

    python3 research/work-items/RE-001-i3906-partial168/verify.py
    PYTHONPATH=tests python3 -m unittest test_partial168_115
