# RE-012 #3927 — Gossip priority map result cleanup

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

How do the two configuration readers distinguish map storage from
a MessagePack error? Each references both enabled and ip_to_override_index,
calls the registered field visitor twice, and passes rsp, rsp+80 and
rsp+136 to the cleanup. Two independent tree calls per reader bind
the success specialization.

| Reader | Field visitor | Cleanup FDE | Tree | Table |
|---|---|---|---|---|
| [0x1bb2790](../RE-001-node115-gossip-priority-keys/README.md) | 0x1839920 | 0x187f2b0 | 0x2476790 | 0x4ad3e0 |
| [0x49eea80](../RE-001-node115-config-byte-keys/README.md) | 0x4811c40 | 0x4853e80 | 0x52489e0 | 0x7f325c |

NEG overflow selects the tree at +8 for 2^63. The next value,
2^63+1, selects the error at +8. The seven compiler table entries
lead to +52 (IO), +112 (return) or +91 (nonempty byte release).
Ordinary nonzero capacity releases the pointer at +8 with stride 16.
Both releases use slot 0x64df4a0 resolving to 0x635de30.
The two extra list words allow the model to fit the error beside the
sentinel. Their meanings and the original element type remain open.

Each complete body matches 95/113 raw. Combined, all 186 bytes outside
ten fields match. Replay checks all destinations and flips one bit per
byte. Only the cleanup bodies count. No node code runs. From the root
with the pinned index, Capstone 5.0.7 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-012-i3927-priority-map-result/verify.py
    python3 -m unittest discover -s tests -p test_priority_map_result_115.py
