# RE-001 #3929 · Wide map iterator in the MessagePack result cleanup

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Register only 0x3015450..0x3015503.

At 0x322e018, 0x322e049 and 0x322e056 the reader calls this cleanup.
The error tag is range checked before a signed table load. Subtract
each PC32 field offset from its addend in the object. Compare those
local labels to the signed offsets based at 0x657988 in the target.
Tags 0 and 1 select +42, 2 through 4 select +137, and 5 and 6 select
+87. The unsigned out-of-range jump also reaches +137.

The deque path calls 0x458eed0. At 0x30154c4 and 0x30154eb the
capacity shifts left five and the result is multiplied by five.
The resulting stride of 160 is also visible in four address steps
inside the deque consumer. The separate tree path reaches 0x3931ce0.

Reuse the allocator in [smallmap drops](../RE-001-node115-foundation-smallmap-result-drops/harness/)
and the nested carrier V in [the JSON retention probe](../RE-001-node115-json-row96/).
V occupies 64 bytes. Sweep the key width and change the error to
rmp-serde 1.3.0. Twelve u64 words plus V match. Four other 179-byte
bodies fail at least one displacement or scale in each release path.
The widths do not identify the original types.

Rust 1.95.0, x86_64-unknown-linux-gnu, ThinLTO, 16 codegen units,
offline vendor paths and no linking or target execution. All 151
stable bytes and 153 of 179 raw bytes agree. Check seven field
destinations and reject a mutation at every position.

From the repository root with Capstone and the pinned index

    a=research/work-items/RE-001-i3929-wide-map-iterator
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_wide_map_iterator_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
