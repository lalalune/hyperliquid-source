# RE-001 #3906 — Deque unwind versus owning tree cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Complete FDE | Reader | Error table | Deque drop | Tree iterator drop |
|---|---|---|---|---|
| 0x189ab00 | 0x1a7eaf0 | 0x4afd70 | 0x24fc670 | 0x24829f0 |
| 0x189bbd0 | 0x1a10da0 | 0x4aff4c | 0x24fc670 | 0x24829f0 |
| 0x486eed0 | 0x4be86f0 | 0x7f5b7c | 0x585c6e0 | 0x52505f0 |
| 0x486fe20 | 0x4b0a060 | 0x7f5d3c | 0x585c6e0 | 0x52505f0 |

All four readers pass rsp+176 twice and rsp+16 once. The word at
+8 selects a tree at 2^63 and an error at 2^63+1. Tree disposal
constructs an owning iterator at rsp+8 with both edges seeded from
the same root. Error tables select IO, return or byte disposal.

Otherwise the deque call at +153 consumes elements before storage
release. Its LSDA protects [146,158) and sends an exception to +246.
Both exits scale nonzero saved capacity by 32 then three and release
through 0x64df4a0. The landing pad then resumes at 0x63f0a50.

The unsafe probe models initialized active fields in opaque storage.
Payload identities and the first word remain unknown. Only these four
bodies count. Replay checks the existing child hashes, 28 table entries,
28 compiler fields and a mutation at every byte. Totals are 1032/1128
raw and 1016/1016 outside fields. No captured code runs.

With Capstone 5.0.7, the pinned index and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run from the repository root

    python3 research/work-items/RE-001-i3906-rmp-deque-tree/verify.py
    python3 -m unittest discover -s tests -p test_rmp_deque_tree_115.py
