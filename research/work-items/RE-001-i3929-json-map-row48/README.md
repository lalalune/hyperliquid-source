# RE-001 #3929 · Two JSON map cleanups with a 48-byte row

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static comparison only.

Use the [smallmap harness](../RE-001-node115-foundation-smallmap-result-drops/harness/)
and the retention pattern from [the 96-byte row](../RE-001-node115-json-row96/).
Patch four procedural macro dependencies to the matching repository
vendor paths for offline Cargo resolution. Build with rustc +1.95.0,
x86_64-unknown-linux-gnu, ThinLTO and 16 codegen units. The linker
is replaced with true. Only the compiler objects are consumed.

A 24-byte key paired with Vec of Vec of u64 or Vec of String produces
identical unplaced code. The symbol order in the records is deterministic
and conveys no identification of the original element type. The older
three-vector layout changes the two shift counts at +173 and +281.
Normal and unwind paths both triple the capacity after shifting by four.

| Reader | First call | Cleanup | Deque | Tree |
| --- | --- | --- | --- | --- |
| 0x2d84360 | 0x2d84a31 | 0x2de9ee0 | 0x2500da0 | 0x2481490 |
| 0x2d96820 | 0x2d96ef1 | 0x2dee930 | 0x24fba40 | 0x2481f00 |

Each reader has four calls 15 bytes apart, alternating rsp+112 and
rsp+80. In each deque helper the two iteration paths advance by 48.
The two 302-byte windows have different bindings at +157 and +205.
All 548 stable bytes match, with 552/604 raw agreement. Resolve all
14 fields and test one bit flip at each byte. No helper receives credit.

From the repository root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-json-map-row48
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_json_map_row48_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
