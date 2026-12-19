# RE-001 #3929 · Optional latency counters in a JSON record

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates. Static replay of the unplaced Rust 1.95.0
ThinLTO section in RE-001-node115-latency-buckets/comparison.json.
The earlier work documents the independent probe and scalar control.

The registered serializer at 0x1548f40 passes two field pointers to
0x159bf00. Combining caller offsets with the callee's tag and value
loads yields the following layout.

| Key | Call | Tag offset | Value offset |
|---|---|---:|---:|
| bucket_n | 0x15491ed | 48 | 56 |
| bucket_n_orig | 0x1549217 | 64 | 72 |

Both calls test RAX and branch on error to 0x154927f. The intermediate
test at 0x15491fb can skip the second call even when the first returns
zero. For tag one the writer calls the registered decimal helper at
0x1599300. For the other path it checks remaining capacity against
three, stores the four bytes of null and advances by four.

The indexed 483-byte body at 0x2ec8740 also passes a comparison outside
the ten compiler fields. Resolving its displacements rejects nine
bindings. Keep only 0x159bf00..0x159c0e3, with 445/483 raw and 443/443
stable bytes equal. Check all destinations and reject one mutation
per byte. No credit for the other copy or either neighboring function.
No target execution or claim about runtime metric values.

From the root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-bucket-option-writer
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_bucket_option_writer_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
