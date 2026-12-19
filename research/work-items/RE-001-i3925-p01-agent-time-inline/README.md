RE-001-i3925-p01-agent-time-inline
==================================

Issue #3925, part list vaults-p01. Two #115 functions (923 bytes) match rebuilt functions outside their relocation
fields (865 bytes raw-equal). They are `<MainAgent as Serialize>::serialize` copies of the agent tracker; the owner
is l1-shared, as for the registered MainAgent windows of RE-010-node115-agent-serialize-borrowed-identity. They were
on the vaults-p01 list only by address proximity.

Windows
-------
- 0x4d6eb40..0x4d6ecb6 (374 B): writer `&mut Vec<u8>` (struct-map flag at +0xb).
- 0x4d6ecc0..0x4d6eee5 (549 B): writer `Vec<u8>` held by value (flag at +0x1b), with the key bytes written inline.

Observations (from #115)
------------------------
- Both are called by 0x52c9980 (2,125 B, not registered), which is called by the registered AgentTracker
  serializer 0x4d6fce0 (fp-exchange.json).
- Keys `v` (an optional time, skipped when None; the field count is 2 - (tag == 0)) and `a` (the 20-byte address
  at +0xc, written with impl-serde `to_hex_raw` through the GOT and `write_str`).
- The registered MainAgent copies (0x3be8ff0 369 B, 0x3be8dd0 544 B) call `serialize_newtype_struct` for the time
  out of line. These two copies call `collect_str` directly (0x5307510, 0x5307170): the newtype is folded in.

Method
------
`harness/` is the RE-010-node115-agent-serialize-borrowed-identity harness with three changes:
1. `Time` is defined in the l1 crate next to the agents (in RE-010 it comes from the util crate). Then its
   `serialize_newtype_struct` folds into the agent serializers, as in these #115 copies.
2. Build device, not a claim about #115: an extra user serializes a `Vec<MainAgent>` through an owned-Vec
   serializer, which keeps that instance out of line (otherwise it is inlined into the anchor function).
3. rmp 0.8.14 instead of 0.8.15. With 0.8.14 every call target of the 549-byte window is function-equal except
   `to_hex_raw` (see below). With 0.8.15 the window still matches, but write_map_len, write_array_len and
   write_str differ.

`to_hex_raw` is the stand-in from the RE-010 util crate (its bytes are not claimed; only the GOT call field
refers to it). The other callees that differ are compiled with different inlining in this build;
only their call fields are in these windows.

`packet.py` is the same script as RE-001-i3925-p01-relationship-pretty-json. It picks the rebuilt function by
symbol and by masked equality with the #115 FDE, and checks every relocation destination against #115. No
relocation value is taken from #115 to build the bodies.

0x4d6eb40 (374 B, 344 raw-equal):
- offset 0x3a: _ZN3rmp6encode13write_map_len -> 0x57ce100, function differs (672 bytes here, 735 in target)
- offset 0x64: _ZN3rmp6encode15write_array_len -> 0x57ceba0, function differs (672 bytes here, 735 in target)
- offset 0x80: anon.3 -> 0x9160e3, data equal (1 bytes)
- offset 0x8d: _ZN3rmp6encode3str9write_str -> 0x57cf860, function differs (1101 bytes here, 1201 in target)
- offset 0xb6: _ZN10serde_core3ser10Serializer11collect_str -> 0x5307510, function equal
- offset 0xd3: anon.4 -> 0x9166b8, data equal (1 bytes)
- offset 0xe0: _ZN3rmp6encode3str9write_str -> 0x57cf860, function differs (1101 bytes here, 1201 in target)
- offset 0x114: _ZN17hl_l1s_maser_util10to_hex_raw -> 0x2eabb50, got function differs (503 bytes here, 398 in target)
- offset 0x11f: _ZN3rmp6encode3str9write_str -> 0x57cf860, function differs (1101 bytes here, 1201 in target)

0x4d6ecc0 (549 B, 521 raw-equal):
- offset 0x3a: _ZN3rmp6encode13write_map_len -> 0x57cdfd0, function equal
- offset 0x64: _ZN3rmp6encode15write_array_len -> 0x57cee80, function equal
- offset 0xcb: _ZN10serde_core3ser10Serializer11collect_str -> 0x5307170, function equal
- offset 0x142: _ZN17hl_l1s_maser_util10to_hex_raw -> 0x2eabb50, got function differs (503 bytes here, 398 in target)
- offset 0x14d: _ZN3rmp6encode3str9write_str -> 0x57cf5d0, function equal
- offset 0x1a1: _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle -> 0x5963a10, function equal
- offset 0x1c8: _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle -> 0x5963a10, function equal
- offset 0x1ed: _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle -> 0x5963a10, function equal
- offset 0x214: _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle -> 0x5963a10, function equal

Reproduce
---------
    sh research/work-items/RE-001-i3925-p01-agent-time-inline/rebuild.sh <empty target dir>
    python3 -B research/work-items/RE-001-i3925-p01-agent-time-inline/packet.py --verify
    python3 tools/run_tests.py --only tests/test_p01_agent_time_inline_115.py

`offline.log` holds the commands and outputs behind every number above.
