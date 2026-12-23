RE-001-i11390-p03-l1map-record-drops
====================================

Issue #11390, part list rust-core-p03. Four #115 functions of two shapes, 362 bytes each, match rebuilt functions
outside their relocation fields: 1,348 of 1,448 bytes are raw-equal.

Windows
-------
- R2, shape 87c16af5b4: 0x2301c00 and 0x594bc90. `core::ptr::drop_in_place` of a record with an `L1Map` of 32-byte
  Copy rows at +0 and an `L1Map` of 20-byte Copy rows at +0x20.
- R3, shape a64032c743: 0x23119a0 and 0x5957790. `core::ptr::drop_in_place` of a record with 8 bytes that need no
  drop, an `L1Map` of 16-byte Copy rows at +8 and an `L1Map` of 40-byte Copy rows at +0x28.

All four are complete .eh_frame FDEs. The records are not named.

Observations (from #115)
------------------------
- Each map is `Small(VecDeque)` or `Large(BTreeMap)` with the niche `i64::MIN` in the deque capacity. Each map is
  tested with `neg`, `jo` (B-tree) and `jae` (empty deque); the deque deallocation (`cap * row size`, flags 0) is the
  fall-through, and each B-tree drop is an inline `dying_next` loop with no element drop.
- The unwind cleanup drops the second map through a separate `drop_in_place`: 0x22f98a0, 0x59453e0, 0x22fcd10 and
  0x5947420. The rebuilt drop of that map is byte-equal to each of them outside relocations (census.json, verdict
  "function equal"). 0x22f98a0 and 0x22fcd10 are registered from RE-002-node115-rust-core-drop-glue and
  RE-002-node115-rust-core-p02-state-drops.
- The `dying_next` callees (0x244be40, 0x2447f90, 0x2450bb0, 0x244c5a0 and their peers) are 938 bytes in #115 and
  922 bytes in this build (verdict "function differs"). Those callees are not claimed here.

Owner
-----
Drop glue is sysroot code: `component: foundation`, `dependency: rust-core`. The record types themselves are
first-party and not identified.

Method
------
`harness/` is a clean-room crate (std only, jemalloc, thin LTO, overflow checks). The records are `repr(C)`
stand-ins with the same layout facts; the row types are Copy arrays of the right sizes, not the node types.
Build devices: `pin` and `drop_two` keep each record drop out of line; `rows_*` are never-inlined
`into_iter().collect()` users that make rustc inline each B-tree drop (shared finding).

`codegen-units = 1` is a build device too. At 16 units the same source gives the same length but another block
layout (`jno` to the deque branch, with the B-tree loop as the fall-through), which is the layout of the windows in
RE-001-i11390-p03-l1map-pair-drop. With one unit the B-tree helpers are in the same module as the drop and the layout
is the one these four windows have. The unit split of the node is not known; this is a build setting that
reproduces the bytes, not a claim about how the node was built.

R1 (shape 9cbf5cb4d0, 0x23038a0 and 0x594d070, 266 B: maps of 104-byte and 72-byte rows) is still in the harness
as a lead. It does not match: 276 B at 16 units, 213 B at 1 unit (offline.log).

`packet.py` is the script of RE-001-i3925-p01-enum-drop-glue, unchanged. Each relocation destination is decoded
from #115 and checked against what the rebuilt object names. No relocation value is taken from #115 to build the
body; the masked fields are filled from #115 only for the raw-equal count.

Reproduce
---------
    sh research/work-items/RE-001-i11390-p03-l1map-record-drops/rebuild.sh EMPTY_TARGET_DIR
    python3 -B research/work-items/RE-001-i11390-p03-l1map-record-drops/packet.py --verify
    python3 tools/run_tests.py --only tests/test_i11390_p03_l1map_record_drops_115.py

`offline.log` holds the commands and outputs behind every number above.
