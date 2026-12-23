# RE-001 node #115: L1Map::remove for nested-map values, codegen-units = 3

Issue #3906. Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** Three complete .eh_frame FDEs with no registered window equal one Rust 1.95.0 ThinLTO function outside
its relocation fields (3 x 579 = 1,737 bytes, 24 relocation fields, every destination consistent, exception tables
equal; records.json, offline.log):

| Start | Bytes | Function | Component |
| --- | ---: | --- | --- |
| 0x4dddf70 | 579 | L1Map::remove, 56-byte row whose value is an L1Map with 112-byte rows | foundation |
| 0x4ddf7e0 | 579 | same shape | foundation |
| 0x4ddfdc0 | 579 | same shape | foundation |

The types are layout stand-ins (`L1Map<Bytes<20>, L1Map<Bytes<20>, Words<11>>>` in src/bin/l1map_operations_cgu3.rs).
A match fixes the layout, not the type names. 0x4dddf70 and 0x4ddfdc0 are the user removals called by the TWAP take
code (RE-006-i3915-twap-take/README.md); the generic code is base/src/l1_map, hence foundation.

## What changed against RE-001-node115-foundation-l1map-remove-nested

That packet (and the foundation-p06 notes) built this shape at 1,051 bytes: BTreeMap::remove inlined into
L1Map::remove. In #115 L1Map::remove calls BTreeMap::remove (0x51d8a70, 601 bytes), VecDeque::binary_search_by
(0x57f4ac0) and wrap_copy (0x580c610) out of line.

Inference (from the sweep below, not from reading rustc): this is the codegen-unit split. When btree::map and
btree::map::entry share a unit, remove_kv inlines into BTreeMap::remove before ThinLTO, which makes it too large to
import into the l1_map unit, so it stays a call. If l1_map shares that unit, or if map and map::entry sit in
different units (then the 328-byte BTreeMap::remove is imported and inlined), the result differs.

The probe gets that split with codegen-units = 3 and a large l1_map unit. src/l1_map_padded.rs is src/l1_map.rs of
the remove-nested packet, unchanged, plus 40 filler functions (pad.py generates it; the test checks that the file
equals the generator output). The filler only stands in for the size of the l1_map unit of the real crate.

## Sweep (sweep.py, offline.log)

| codegen-units | L1Map::remove | BTreeMap::remove |
| ---: | ---: | ---: |
| 1 | 1418 | inlined |
| 2 | 934 | 328 |
| 3 | **579** | **601** |
| 4 | 700 | 601 |
| 8 | 700 | 601 |
| 16 | 1051 | 328 |

Only codegen-units = 3 gives the #115 sizes. The 601-byte BTreeMap::remove is not registered here: 0x51d8a70 is
already registered by another packet, and this packet stores no comparison of it.

Unknowns: the real key and value types; the real unit layout of the crate (the filler models its size, it is not a
reconstruction).

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-cgu/pad.py
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-cgu/rebuild.py --build DIR --write --discover
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-cgu/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-cgu/sweep.py DIR2
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-cgu/register.py
    python3 tools/run_tests.py --only tests/test_foundation_l1map_remove_cgu_115.py

The build, object scan and comparison are those of RE-001-node115-alt-l1map-ops/rebuild.py (cargo +1.95.0
--release, ThinLTO, overflow checks, jemalloc). Nothing is executed. register.py writes
research/byte-windows/foundation-l1map-remove-cgu.json and pins records.json and bodies.bin.
