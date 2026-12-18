# RE-009 #3923 — State result ownership on unwind

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Complete FDE | Caller | Zero tag | Error | Raw |
|---|---|---|---|---|
| 0x1d936c0 | [0x1f3d760](../RE-010-node115-agent-tracker-restore-link/README.md) | 0x1d990c0 | 0x1daeb80 | 83/100 |
| 0x3f1c010 | [0x404c260](../RE-009-abci-state-read-115/README.md) | 0x3f22170 | inline with 0x3f38b20 | 117/138 |

Each caller saves the exception in RBX and forwards a discriminant in RDI
and allocation in RSI at four cleanup sites. Three direct success drops
and two direct error calls per caller independently distinguish the two
specializations. The second error path releases nonempty text for inner
tag zero or transfers the word at +8 to IO cleanup for tag one.

Both normal tail release and landing pads select 10152 bytes on success
and 40 on error. The LSDA records at 0x1c7eb4 and 0x311c78 select
different pads for these sizes. Both use slot 0x64df4a0 (relative target
0x635de30), with exceptional continuation to 0x63f0a50. Large is opaque.
Original Rust types and equivalence of the two success callees remain
unknown. No caller or callee coverage is added.

Static Rust rebuild matches 200/238 raw and 194/194 outside eleven
compiler fields. Replay checks every field destination and flips one
bit at each byte position. No node code runs. From the repository root
with Rust 1.95.0 targeting x86_64-unknown-linux-gnu, Capstone 5.0.7
and the pinned FDE index, run

    python3 research/work-items/RE-009-i3923-state-result-drop/verify.py
    python3 -m unittest discover -s tests -p test_state_result_drop_115.py
