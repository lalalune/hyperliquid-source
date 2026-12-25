RE-001-i11390-p03-l1map-pair-drop

> **Registration, 2026-12-23.** These extents are now registered by RE-001-i3929-paired-map-exits (compiled by another session); the merge `855a03e3e8` on main dropped the windows of this packet from `dep-rust-core-p03.json` as duplicates. This packet registers nothing; it stays as independent build evidence for the same extents (`packet.py --verify` still passes).
=================================

Issue #11390, part list rust-core-p03. Four #115 functions of one shape, 276 bytes each, match one rebuilt function
outside their relocation fields: 1,000 of 1,104 bytes are raw-equal.

Windows
-------
- 0x24ae690, 0x277b250, 0x57dbb30, 0x5b165d0 (276 B each, complete .eh_frame FDEs): `core::ptr::drop_in_place` of a
  record that holds two `L1Map`s.

Observations (from #115)
------------------------
- The first 0x20 bytes of the record are not touched (no drop).
- +0x20: an `L1Map` (`Small(VecDeque(K, V))` or `Large(BTreeMap(K, V))`, niche `i64::MIN` in the deque capacity).
  Small frees `cap * 32` bytes, flags 0. Large is dropped inline: a `dying_next` loop with no element drop
  (0x244be40 for the first two copies, 0x51e48d0 for the other two).
- +0x40: a second `L1Map`. Small frees `cap * 20` bytes, flags 0. Large tail-calls an out-of-line `BTreeMap` drop
  (0x24726c0 or 0x5247710).
- The unwind cleanup drops the second map through a separate `drop_in_place` of that `L1Map`: 0x24aa710, 0x2775780,
  0x57d70d0 and 0x5b0ad00. The rebuilt drop of the `L1Map` with `([u8; 20], ())` rows is byte-equal to each of them
  outside relocations (census.json, verdict "function equal"). The registered labels of 0x57d70d0 and 0x5b0ad00 name
  a MessagePack struct reader. That does not fit this evidence and should be checked by the owner of those windows.
- The record type is not named.

Owner
-----
Drop glue is sysroot code: `component: foundation`, `dependency: rust-core`. The record type itself is first-party,
but it is not identified here.

Method
------
`harness/` is a clean-room crate (std only, jemalloc, thin LTO, 16 codegen units, overflow checks). `Rec` is a
`repr(C)` stand-in with the same layout facts: `[u64; 4]`, an `L1Map` of `([u8; 20], u64)` rows and an `L1Map` of
`([u8; 20], ())` rows. The key and value types of the node are not known; Copy types of these sizes give this body.
Build devices: `keep_set` is an extra user of the second map, and `rows1` is a never-inlined `into_iter().collect()`
of the first B-tree, which makes rustc inline that B-tree drop as #115 does (shared finding). `repr(C)` is used
because the default rustc field order puts the Copy fields last.

`packet.py` is the script of RE-001-i3925-p01-enum-drop-glue, unchanged. Each relocation destination is decoded
from #115 and checked against what the rebuilt object names: equal functions, the jemalloc and PLT entries, and two
callees per copy that differ (the stand-in B-tree instances, equal in length: 938 and 845 bytes). No relocation value
is taken from #115 to build the body; the masked fields are filled from #115 only for the raw-equal count.

Reproduce
---------
    sh research/work-items/RE-001-i11390-p03-l1map-pair-drop/rebuild.sh EMPTY_TARGET_DIR
    python3 -B research/work-items/RE-001-i11390-p03-l1map-pair-drop/packet.py --verify
    python3 tools/run_tests.py --only tests/test_i11390_p03_l1map_pair_drop_115.py

`offline.log` holds the commands and outputs behind every number above.
