# RE-001 3906: drop glue of a gossip connect/bootstrap async state machine at 0x2c83740 and its copy 0x5a3c2b0

Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Observations

- 0x2c83740 and 0x5a3c2b0 (326 B each, equal apart from displacements) are drop_in_place of one async state machine.
  Callers: 0x2ca5a36 and three sites in the 34 KB poll at 0x2cc1120; 0x5a3f2ce, 0x5a5c6cf and three sites in the poll at
  0x5a82670. Both polls reference the gossip bootstrap strings ("queried gossip status", "gossip_server_connect_to_peer",
  "async_sleep_retry retries exhausted", "failed to find a peer to connect to").
- Layout read from the body: Vec<u32> at +0 (freed with sdallocx(ptr, cap * 4, 0) through the GOT), state byte +0x58,
  nothing dropped when unresumed. Suspend 3: one call for a future at +0x60. Suspend 4: states +0xe00, +0xdf8, +0xdf0
  (0: drop a 1080-byte value at +0xb8), +0xdea (0: drop the same type at +0x518; 3: drop a future at +0x950, then clear
  the flag +0xde9). Suspend 5: states +0xf0 and +0xe8, then a two-Arc handle enum (tag +0x78, Arc +0x80, drop_slow through
  GOT slots 0x64dfdb8 / 0x64dfdc8, the same slots as the sleep in RE-001-node115-gossip-timer-future-drop) and a timer
  entry at +0x88 (out of line). Unwind pads drop the entry after a failing Arc release and always free the Vec.

## Result

| Window | Bytes | Raw equal | Relocation fields | Equal outside relocations |
|---|---:|---:|---:|---|
| 0x2c83740 | 326 | 289 | 11 | yes |
| 0x5a3c2b0 | 326 | 295 | 11 | yes (same compiled body) |

Two new windows, 652 bytes, 584 raw-equal, registered under node-runtime in
research/byte-windows/node-runtime-gossip-connect-future-drop.json. Every byte outside the relocation fields is checked by
a single-byte control; build.sh runs twice and both builds must be equal (offline.log).

## Build

rustc 1.95.0, opt-level 3, thin LTO; crate up (HA, HB, Arc releases) with -Zshare-generics so Arc::drop_slow is called
through the GOT. The global allocator in main.rs copies the tikv-jemallocator 0.6 layout_to_flags logic and calls
mallocx/sdallocx from the stub shared library je.c (built by build.sh with gcc), so frees are GOT calls as in #115.
Stand-ins (main.rs): outer { v: Vec<u32>, c: [u64; 8] } awaits F3, f4 -> f4b -> f4c(x: X, _pad) -> f4d(x) -> F4e, or
f5 -> f5b(SleepLike). Trials in this run: without the allocator shim the Vec free differs (ratio 0.94); f4c using pad
adds a drop flag in f4c (0.81); f4d needs a bool local and a conditional move of x to get its two bytes at +0xde8/+0xde9;
an async fn as innermost future stores x twice (moved argument), so F4e is a 1176-byte struct future with an
out-of-line Drop.

## Inferences and limits

- Attributed to node-runtime: both callers are the gossip bootstrap/connect future polls. The real futures are not named;
  suspend 5 is probably the retry sleep (async_sleep_retry) and the Arc pair the tokio scheduler handle.
- 0x5a3c2b0 reuses the 0x2c83740 compiled body; callees are other copies in another unit, not compared.

## Reproduce

    python3 -B research/work-items/RE-001-node115-gossip-connect-future-drop/verify.py --build
    python3 -B research/work-items/RE-001-node115-gossip-connect-future-drop/verify.py
    python3 -B -m unittest tests/test_node_runtime_gossip_connect_future_drop_115.py
