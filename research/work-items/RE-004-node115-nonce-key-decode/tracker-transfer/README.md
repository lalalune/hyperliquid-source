# RE-010 #3914 · Physical AgentTracker success transfer

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c2990f4fa91c88153c1a001ebdeb04d44f51fffd. Run from root
`bash research/work-items/RE-004-node115-nonce-key-decode/tracker-transfer/replay.sh`.
offline.log records tool versions, readelf boundaries, body hashes and
selected raw instructions at ELF VAs (text file offset VA minus 4096).
Static only. No node execution.

Previously extra-map established the extent at the callers. Here each
successful positional return at rsp+240 hex receives 72 unique byte
labels. Field names follow positional-parent and extra-map. trace.py
follows scalar and SIMD moves and the memcpy relocation, including the
split fifth record, the 288-byte prefix and the return's separate first
two words. Both direct callers retain every label in order.

| Callee | Inferred field | Result offset | Stack after 1d81d5f | Stack after 1f2c2fd |
|---|---|---|---|---|
| 1e363c0 | main | 0 | 2de0 | 5c30 |
| 1e2c090 | extra | 48 | 2e28 | 5c78 |
| 1e30f40 | reverse | 90 | 2e70 | 5cc0 |
| 1e2e860 | nonce | d8 | 2eb8 | 5d08 |
| 1e33cd0 | pending | 120 | 2f00 | 5d50 |

All offsets hexadecimal. 720/720 destination labels agree. Each adjacent
field swap disturbs 144 labels. Assumes successful lookahead, conversion
and close on the path in positional-parent. Selected slices omit checks
and unrelated work between moves. Labels include padding and do not imply
initialized bytes. No named path proof, heap layout, compiled comparison,
mask, registration or gate claim. Next exercise erase accesses at +48
and +120 against the decoded logical collections.
