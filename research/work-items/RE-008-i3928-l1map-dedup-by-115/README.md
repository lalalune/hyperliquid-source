RE-008-i3928-l1map-dedup-by-115
===============================

Four complete node #115 functions are `Vec::dedup_by` instances with the key-equality closure of
`L1Map::from_iter` (`if a.0 == b.0 { swap(a, b); true }`, so the later row of equal keys is kept).
Their callers are the L1Map::from_iter windows registered by
[RE-008-i3928-l1map-extend-from-iter-115](../RE-008-i3928-l1map-extend-from-iter-115/README.md).
A rustc 1.95.0 rebuild of `probe.rs` reproduces every byte outside relocation fields, and every
relocation resolves to the same #115 destination (`offline.log`). These are alloc-crate bodies:
they are registered with `dependency: rust-alloc` in
`research/byte-windows/dep-rust-alloc-l1map-dedup.json`, component by caller.

| start | end | bytes | raw equal | outside relocations | row | component | caller |
|---|---|---:|---:|---:|---|---|---|
| 0x3d98e30 | 0x3d98ff5 | 453 | 437 | 437/437 (4 relocations) | (K2(u64, bool), BTreeSet<Address>), 40 B | risk | 0x3c6d69e in 0x3c6d620 |
| 0x3d9b280 | 0x3d9b3e5 | 357 | 357 | 357/357 (0) | (Address, [u8; 2]), 22 B | exchange | 0x3c6d500 in 0x3c6d480 |
| 0x3d99ff0 | 0x3d9a112 | 290 | 290 | 290/290 (0) | (Address, ()), 20 B | risk | 0x3c6d827 in 0x3c6d7b0 |
| 0x3d992b0 | 0x3d995b6 | 774 | 766 | 766/766 (2) | (Address, (Vec<[u64; 9]>, [u64; 7])), 104 B | assets | 0x3c6d9b5 in 0x3c6d940 |

Total 1,874 bytes in 4 newly registered windows (none of the extents was registered before;
`overlaps.py` printed nothing). 0x3d98e30 was on the staking-p01 part list; 0x3d9b280,
0x3d99ff0 and 0x3d992b0 were on rust-alloc part lists and fall out of the same probe.

Observations
- 0x3d98e30 compares the u64 at +0 and the byte at +8 of each 40-byte row, swaps the rows, and
  drops the 24-byte value at +0x10 through 0x392ffe0, which RE-002 registered as
  `drop_in_place::<BTreeMap<[u8; 20], SetValZST>>` (a `BTreeSet<[u8; 20]>`). On unwind it moves
  the tail with memmove (GOT slot 0x64df568, an imported symbol).
- The two Address rows need no relocations: equality is inlined and the values need no drop.
- 0x3d992b0 compares a 20-byte key and frees the buffer of 72-byte elements at +0x18 of a dropped row.

Inferences
- The real 40-byte row of 0x3c6d620 is (16-byte key, BTreeSet<Address>). The key is a u64 plus
  one byte compared for equality; a bool and a 3-variant enum give the same bytes, so the byte
  type is not determined. The extend packet used a (u64, DropN<4>) stand-in; its from_iter body
  0x3c6d620 is equal with the stand-in and with the real row. Likewise the 104-byte row of 0x3c6d940
  is (Address, (Vec<[u64; 9]>, [u64; 7])), not the (u64, ...) stand-in; that from_iter body is equal
  with both (`negatives.py`, caller lines).

Negative and neutral results (`negatives.py`, output in `offline.log`)
- Row (u64, DropN<4>): 0x3d98e30 comes out 396 bytes instead of 453.
- Key K2(u64, Kind) with a 3-variant enum: equal (neutral).
- Row (u64, (Vec<[u64; 9]>, [u64; 9])) for trigger_d: 0x3d992b0 comes out 748 bytes instead of 774.

Reproduce
- `python3 research/work-items/RE-008-i3928-l1map-dedup-by-115/verify.py` (`--static` rechecks
  committed bytes only); `callers.py`; `negatives.py`.
- Flags: rustc +1.95.0 `--edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes
  -Ccodegen-units=16 -Crelocation-model=pic`; jemalloc global allocator as in probe.rs.

## Registry update (2026-12-22)

The 0x3d9b280..0x3d9b3e5 row is no longer registered from this packet: while it waited to be pushed,
node115-keep-last-rows-3d9b280 (RE-001, foundation-keep-last-rows.json) registered the same extent
from its own rebuild. The comparison above stays as evidence; that extent is not credited here, so
this packet registers 2 windows (0x3d98e30 and 0x3d992b0), 1,227 bytes. The 0x3d99ff0 row was
dropped earlier because node115-i3912-l1map-par-dedup-3d99ff0 already registered it.
