# RE-012: timed decode wrappers of net_utils typed.rs in node 115

- Component: transport, issue 3911. Target: Linux x86-64 node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- 7 complete functions, 2,070 bytes (1,778 raw-equal). The first five (1,436 bytes) were registered earlier; 0x58606f0 and
  0x5860830 (634 bytes) are newly registered by issue 3912 (action-wire p05 list, owner transport). They match outside the relocation fields of
  the compiler. They have no literal operands.
- Static analysis and compilation only. The captured binary is never run.

| Address | Bytes | Decode it calls (registered) | Caller |
| --- | ---: | --- | --- |
| 0x5860970 | 282 | 0x4e4a1e0, 24-byte Copy payload | 0x5a60a50 |
| 0x5860a90 | 282 | 0x4e47570, 24-byte payload | 0x5a64aa0 |
| 0x5860bb0 | 282 | 0x4e49490, 16-byte Drop payload | 0x5a806f0 |
| 0x5860e10 | 282 | 0x4e48760, 24-byte Drop payload | 0x59f73d0 |
| 0x5860cd0 | 308 | 0x4e483d0, 160-byte enum | 0x5a64aa0 |
| 0x58606f0 | 317 | 0x4e465a0, 48-byte 5-variant Drop enum | call at 0x5a6b8b5 |
| 0x5860830 | 317 | 0x4e49110, 40-byte payload | call at 0x5a77b1f |

## Observations

- Each wrapper reads the clock, calls maybe_block_in_place with the closure state (bytes and a reference to the
  limit), reads the clock again and subtracts. When the blocking flag is set it makes sure the once cell of the
  cached arguments (build_mode, 0x64f01d8) is initialized. It returns the decode result without the consumed length.
- harness/src/timed.rs is the source. The limit is passed by value and captured by reference, and the tuple
  returned by maybe_block_in_place is split; without either, the body differs.
- The body of the four 282-byte wrappers does not depend on the type, so one compiled body (t1232) is equal to all four. Only callees tell
  them apart, and each compiled symbol is one target address in each record.
- t1447 (timed!(t1447, Enum5Drop)) is the same wrapper around the 48-byte Enum5Drop decode of typed.rs. Its one
  compiled body is equal to both 317-byte functions outside relocation fields; they differ only in callees: 0x58606f0
  calls 0x4e465a0 and drops through 0x57d7990, 0x5860830 calls 0x4e49110 and drops through 0x57d82b0. The payload of
  0x5860830 is not rebuilt here, only a layout of the same size (the result is 48 bytes in both).
- harness/src/typed.rs is copied from RE-012-i3911-net-utils-maybe-block-in-place-wave3, and harness/src/w2.rs
  (the 160-byte enum and its decode) from the wave2 packet. In w2.rs variant 0 holds T24Drop instead of Vec<u8>:
  same layout, but its drop can unwind. 0x5860cd0 has the landing pad that calls panic_in_cleanup, and only
  matches with such a drop (with Vec<u8> it is 302 bytes).

## Inferences and limits

- The callees maybe_block_in_place and the drop of the decode result are compiled differently here: the compiled
  maybe_block_in_place is 296 bytes, the registered node instances 897 to 1,368, because the decode closure is not
  inlined in this harness. offline.log lists every callee with both sizes. The wrapper bodies do not depend on this.
- The names of the wrapper and of the payload types are not known; the types are those of the wave3 packet.
- Unwind tables are not compared, and no gate changes.

## Reproduce

    python3 -B rebuild.py              replay the stored bodies and reject five altered copies
    python3 -B rebuild.py --callees    list the callees
    python3 -B rebuild.py --build DIR  compile (rustc 1.95.0, vendored crates) and compare

rebuild.py uses engine.py of RE-012-node115-state-encoders. offline.log is the output of these commands.
