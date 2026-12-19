# Can two level reader cleanups identify the composition of a 136-byte row?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [two registered readers](../RE-001-node115-foundation-small-map-json-wave2)
at 0x2d73e10 and 0x2d6f880 each have four cleanup sites, alternating
stack offsets 112 and 80. They call 0x2dedc50 and 0x2def020 respectively.
In the two 136-byte cases,
both drops bind the same seven destinations here.

A shift by seven and LEA at +173 and +177 multiply capacity by
128 + 8. The unwind exit repeats the calculation at +284 and +288.
The deque helper 0x24fa0d0 independently advances by 136 at four
sites. The [registered tree helper](../RE-001-node115-paired-level-maps)
at 0x2480ed0 first calls 0x244a820 twice in instruction order.

| Key bytes | Vectors | Row bytes | Compiler bytes |
| ---: | ---: | ---: | ---: |
| 64 | 3 | 136 | 308 |
| 40 | 4 | 136 | 308 |
| 88 | 2 | 136 | 308 |
| 72 | 3 | 144 | 302 |

The first three layouts yield identical unplaced sections with
different deque and iterator symbols. The cleanup body alone cannot
determine the original key shape or vector count. Only the first
model is registered. The probe uses the [row96](../RE-001-node115-json-row96)
two-consumer pattern. No helper or application type is claimed.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu,
Capstone and the indexed binary.

    python3 research/work-items/RE-001-i3906-level-result/verify.py
    PYTHONPATH=tests python3 -m unittest test_level_result_115

Across the two complete FDEs, 564/616 bytes match raw and 560/560
match outside fourteen compiler fields. All destinations and 616
one-bit mutations are checked.
