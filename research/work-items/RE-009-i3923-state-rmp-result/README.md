# RE-009 #3923 — MessagePack state result ownership

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [checkpoint reader](../RE-009-i11358-checkpoint-scan-callers/README.md)
and [join decoder](../RE-015-node115-join-chain-decode/README.md)
both identify successful state decoding with tag 9. What happens to a
partially consumed result when either reader unwinds?

| Reader | Cleanup FDE | Success drop | Independent call | Error table |
|---|---|---|---|---|
| 0x1b44f30 | 0x187a5e0 | 0x18802e0 | 0x1b4600e | 0x4acdc0 |
| 0x4bacee0 | 0x484f310 | 0x4854da0 | 0x4badfbe | 0x7f2c58 |

Each reader passes rsp+0x2850 once and rsp+0x88 twice. Tag 9 takes
the box at +8. Each LSDA protects the payload call and selects +109
to release the same 0x27a8 bytes on unwind as on normal return. The
allocator slot 0x64df4a0 resolves to 0x635de30. The 3451-byte payload
drops are opaque. Their identity and internals remain open.

For error tags 0/1 the table selects +57 (0x189e140 or 0x48722a0).
Entries 2 through 4 select +101 to return. Entries 5 and 6 select +73
for nonempty byte disposal. Tables and callees earn no coverage.

Both 136-byte functions match 115 raw bytes each and all 224 bytes
outside twelve compiler fields combined. Static replay checks every
target, signed table entry and a mutation per byte. No node code runs.
With Capstone 5.0.7, the pinned index and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run from the root

    python3 research/work-items/RE-009-i3923-state-rmp-result/verify.py
    python3 -m unittest discover -s tests -p test_state_rmp_result_115.py
