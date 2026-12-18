# RE-001 #3906 — Adjusted pointers on MessagePack success tails

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [vault drop analysis](../RE-001-i3925-vaults-vault-drop-glue/README.md)
identifies 0x3008b90 as a caller of 0x30253c0. Which subobject reaches
the child? Both the IO and success tails adjust RDI. These offsets are
relative to the argument at each of three stack cleanup calls per reader.

| FDE | Error test | Success pointer | Error byte | Success child |
|---|---|---|---|---|
| 0x3008b90 | dword 3 at +24 | +24 | +32 | 0x30253c0 |
| 0x3014730 | dword 2 at +8 | +8 | +16 | 0x302e530 |
| 0x300b450 / 0x3019bf0 | sentinel at +8 | +8 | +16 | 0x30288c0 / 0x302f5e0 |
| 0x300d4b0 / 0x301b670 | sentinel at +24 | +24 | +32 | 0x302c540 / 0x302f6c0 |
| 0x300d970 | sentinel at +32 | +32 | +0 | 0x302b230 |

Sentinel means the high bit alone. The IO arm adds eight to the error
byte offset before jumping to 0x3025e80. The last layout puts the error
before the tested word. Every reader independently calls its success
target twice. The model substitutes the predicate and two word offsets.
Child identities and full source types remain open.

Static replay verifies 35 calls, 49 table entries and one mutation at
each byte. Seven complete FDEs match 417/513 raw and 401/401 outside
28 fields. No table or child credit. No node code runs. From the root
with Capstone 5.0.7, the pinned index and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-rmp-adjusted-tail/verify.py
    python3 -m unittest discover -s tests -p test_rmp_adjusted_tail_115.py
