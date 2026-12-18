# RE-010 · Three protected map releases in exchange callers

Exchange / rust-core, #3919. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [lower closure inventory](../RE-010-i3919-exchange-lower-closure/README.md)
leaves 0x2c9ffe0 open. Two other callers have independent
[perp_meta.rs](../RE-001-node115-loc-edge-54d46df/README.md)
[references](../RE-001-node115-loc-edge-54da38f/README.md). All three
use a 57-byte protected interval. The map cleanup call begins eight
bytes in. Action 1 sends an exception to the interval start +78,
where the call resolves through 0x64df4c0.

| Caller | Argument | Call | Cleanup | Secondary pad |
|---|---|---|---|---|
| 0x2bf2ed0 | RSP+0xd0 | 0x2bf895e | 0x2c9ffe0 | 0x2bf89a4 |
| 0x54cfa90 | RSP+0x570 | 0x54d562e | 0x563b820 | 0x54d5674 |
| 0x54d57b0 | RSP+0x570 | 0x54db2fe | 0x563b820 | 0x54db344 |

The [liquidation layout](../RE-010-node115-liquidation-drop/README.md)
also works here. Rebuilding with two codegen units and an explicit
allocator emits the same 130 bytes. Both new destinations release
32-byte deque rows or drop a tree at +32, then free 20-byte keys.
The protected tree call at +23 has its own pad at +91. Tree targets
are 0x2474d20 and 0x5246190. The shared layout cannot establish the
callers' business purpose or precise key type.

The archive stores one unplaced section. Only the two new FDEs count,
224/260 raw and 220/220 outside ten compiler fields. The previous
liquidation windows and both trees are excluded. Replay checks each
byte mutation and parses all three caller call-site tables.

Run from the root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned FDE index. No captured code executes.

    python3 research/work-items/RE-010-i3919-perp-map-unwind/verify.py
    python3 -m unittest discover -s tests -p test_perp_map_unwind_115.py
