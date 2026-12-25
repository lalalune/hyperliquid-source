# RE-001 3906: drop glue of a nested async state machine at 0x2a95c40 (node-runtime, gossip connections)

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. The captured
executable is only read. No gate changes.

## Result (census.json, offline.log)

One window, 253 bytes, relocation-qualified: 216 bytes are raw-equal and all 213 bytes outside the 10 relocation fields
are equal. Changing any single one of those 213 bytes is rejected by the masked comparison (verify.py). Two fresh builds
give the same body.

## Observations (from the node bytes)

- The function reads a state byte at +0x29. State 3: if the byte at +0xa8 is 3, it drops a handle at +0x38/+0x40 and then
  calls 0x2abc7e0 on +0x48. State 4: if the bytes at +0xc0 and +0xb8 are 3, it does the same at +0x48/+0x50 and +0x58.
  Other states drop nothing.
- The handle is a two-variant enum: tag byte 0 releases an Arc whose drop_slow is reached through GOT slot 0x64dfdb8
  (0x5ce86d0), any other tag one through slot 0x64dfdc8 (0x5ce8da0). This is the shape of a runtime handle enum
  (current-thread or multi-thread scheduler); the names are not established.
- 0x2abc7e0 is registered as a timer entry drop (transport). The unwind pads drop that entry after a failed Arc release and
  call the cleanup-panic entry (GOT 0x64df4c0), so the entry drop can unwind.
- Seven direct callers: 0x2a9f4d5 and 0x2a9f4fb (in 0x2a9f4a0), 0x2aa5b51, 0x2aa78b1, 0x2aad8b0, 0x2ad06f5 (in 0x2accee0,
  which holds the strings "closing gossip stream" and "could not read tcp greeting") and 0x2ad4702.

## Source (main.rs, up.rs; MIT, layout stand-ins)

An outer async fn with a [u32; 5] argument used before the first await and a bool used after the last awaits inner3 and
then inner4, which awaits inner4b. inner3 and inner4b build a SleepLike { h: Handle, e: Entry } after their first poll and
keep it across a never-ready await. Handle has two Arc variants; their drop_slow comes from crate up, compiled with
-Zshare-generics=yes, so the probe calls them through the GOT as the node does. Entry is 0x60 bytes with an out-of-line
Drop that can panic. The sizes were chosen so that the async layouts put the state bytes and fields at the node offsets.

## Registration status

Not registered. Before this packet landed, main registered the same extent [0x2a95c40, 0x2a95d3d) as
node115-reversed-choice-blocks-2a95c40 (RE-001-i3929-reversed-choice-blocks, an unmatched same-extent candidate under
foundation/rust-core). Following the registry rule of 2026-12-23 (leave a repeated extent unregistered), the window this
rebuild would add is kept in withdrawn.json; it is equal outside relocations and could replace the main entry if the module
lead decides so.

## Inferences and limits

- Attributed to node-runtime: the callers are drop glue of gossip connection futures, and the surrounding first-party
  windows are mostly node-runtime. The real futures (likely timer-guarded steps of a connection task) are not named.
- Only the drop glue is compared. The type names, the Arc payloads and the timer entry are stand-ins; callee bodies are
  not compared (every callee in census.json is external).

## Reproduce

    python3 -B research/work-items/RE-001-node115-gossip-timer-future-drop/verify.py --build
    python3 -B research/work-items/RE-001-node115-gossip-timer-future-drop/verify.py
    python3 -B -m unittest tests/test_node_runtime_gossip_timer_future_drop_115.py
