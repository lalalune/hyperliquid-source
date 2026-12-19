# RE-010 #3919 · Question validation to application

Static Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange. Reuse validate.bin and apply.bin from the independent
RE-010-i3919-exchange-question-validate and -apply Rust 1.95.0 packets.
Both comparison files and both unplaced sections are digest checked.

The RELATIVE slots 0x64e7df8 and 0x64e7e00 give paired call sites.

| Wrapper | First call | Result stack offset | Second call | Input stack offset |
|---|---|---:|---|---:|
| 0x2c5d0f0 | 0x2c5d14a | 176 | 0x2c5d28b | 352 |
| 0x55d6ab0 | 0x55d6b06 | 128 | 0x55d6c38 | 352 |
| 0x55d6d60 | 0x55d6db6 | 128 | 0x55d6ee8 | 352 |

Each caller tests the leading word against one. Starting at the JNE
destination, the verifier follows stack loads through registers into
the application input. Each write must have a live source of equal
width. Seven 16-byte stores and one 8-byte store cover [0,120)
exactly once. All three maps consume [8,128) of the result.

The last two qwords written at validation offsets 112 and 120 thus
reach application offsets 104 and 112. The application loads them
into R14 and R13. This establishes the byte correspondence across
different caller frames without assuming a Rust enum layout or key
type. It covers this branch only.

| Complete FDE | Raw equal | Outside compiler fields |
|---|---:|---:|
| 0x3c08a60..0x3c08cfe | 619/670 | 614/614 |
| 0x3c07ba0..0x3c07de0 | 547/576 | 540/540 |

All 23 destinations must agree. Reject a one-bit mutation at each
byte via comparison or destination check. No target execution,
wrapper credit, helper credit or placement claim.

From the checkout root with Capstone and the pinned index

    a=research/work-items/RE-010-i3919-question-result-handoff
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_question_result_handoff_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
