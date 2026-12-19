RE-001-i3925-p01-enum-drop-glue
===============================

Issue #3925, part list vaults-p01. One #115 function, 63 bytes, matches a rebuilt function outside its four relocation
fields (47 of 63 bytes raw-equal); its eight-entry jump table is equal.

Window
------
- 0x44e1bb0..0x44e1bef (63 B, complete .eh_frame FDE): `core::ptr::drop_in_place` of an enum with a tag byte at +0.

Observations (from #115)
------------------------
- Jump table at .rodata 0x7d0098, eight entries: tags 0, 1, 2, 3 and 5 return; tag 4 tail-calls 0x3934540 (B-tree
  map drop, registered with a layout-equivalent stand-in type) on +8; tag 6 tail-calls it on +0x10; tag 7 frees a
  Vec of 32-byte elements whose capacity is at +0x10 and pointer at +0x18 (`_rjem_sdallocx` through the GOT,
  flags 0).
- Callers: 0x44d69f0 and 0x44d7210 (both unregistered), reached through GOT slots from the action-dispatch
  sign_validator_set_update and validator_sign_withdrawal handlers. Both callers also call staking and bridge
  helpers (signer_key, withdrawal key lookups, raw signature tracker add). The enum's name is not established.

Owner
-----
Drop glue is sysroot code: `component: foundation`, `dependency: rust-core`, like 0x3934540. Not vaults code;
it was on the vaults-p01 list only by address proximity.

Method
------
`harness/` is a clean-room crate (std only, jemalloc, thin LTO, 16 codegen units). The enum `E` is a stand-in
with the same layout facts; its map is `BTreeMap<[u64; 3], u64>`, which is not the node's type (its drop is
845 bytes here and 849 in #115). `use_m` and the panic path are extra users that keep that drop out of line.
`packet.py` (same script as RE-001-i3925-p01-relationship-pretty-json) checks every relocation:
- offset 0x6: .rodata._ZN4core3ptr49drop_in_place$LT$hl_node115_enum_drop_glue..E$GT$ -> 0x7d0098, jump table 8/8
- offset 0x29: _rjem_sdallocx -> 0x635de30, got function not in build
- offset 0x32: _ZN4core3ptr99drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$$u5b$u64$u3b$$u20$3$u5d$$ -> 0x3934540, function differs (845 bytes here, 849 in target)
- offset 0x3b: _ZN4core3ptr99drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$$u5b$u64$u3b$$u20$3$u5d$$ -> 0x3934540, function differs (845 bytes here, 849 in target)

No relocation value is taken from #115 to build the body.

Reproduce
---------
    sh research/work-items/RE-001-i3925-p01-enum-drop-glue/rebuild.sh <empty target dir>
    python3 -B research/work-items/RE-001-i3925-p01-enum-drop-glue/packet.py --verify
    python3 tools/run_tests.py --only tests/test_p01_enum_drop_glue_115.py

`offline.log` holds the commands and outputs behind every number above.
