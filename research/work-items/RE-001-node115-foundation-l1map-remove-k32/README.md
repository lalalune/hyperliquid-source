# RE-001 node #115: L1Map::remove, 32-byte key and 376-byte value, codegen-units = 3

Issue #3906. Node #115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** One complete .eh_frame FDE with no registered window equals one Rust 1.95.0 ThinLTO function outside
its relocation fields (385 bytes, 6 relocation fields, every destination consistent; records.json, offline.log):

- 0x4ddf0e0, 385 bytes: L1Map::remove, 408-byte row (32-byte key, 376-byte value with a capacity niche at
  offset 0), component foundation.

In #115 it calls BTreeMap::remove (0x51d6cd0, 556 bytes, not registered here), VecDeque::binary_search_by
(0x57fb730) and wrap_copy (0x5815750) out of line.

Method: this packet reuses the build of RE-001-node115-foundation-l1map-remove-cgu unchanged (same
src/l1_map_padded.rs from pad.py, same Cargo.toml with codegen-units = 3, same rebuild.py) and adds one stand-in
layout to the probe: k32: Bytes<32> => Pair<Vec<u8>, Words<44>> in src/bin/l1map_operations_k32.rs, next to the two
layouts of that packet. The types are layout stand-ins; a match fixes the layout, not the type names.

## Observations (offline.log)

- codegen-units = 3 gives 385 bytes for the new layout and 579 bytes for the two layouts of the cgu packet, the #115
  sizes for both shapes. 1, 2, 4 and 16 give other sizes for at least one of them; 8 also gives 385 for this layout
  but 700 for the others.

## Inference and unknowns

The generic code is base/src/l1_map, hence foundation; the caller of 0x4ddf0e0 was not identified. The real key and
value types and the real unit layout are unknown (the filler and the extra layouts model them, they do not
reconstruct them). This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-k32/pad.py
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-k32/rebuild.py --build DIR --write --discover
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-k32/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-l1map-remove-k32/register.py
    python3 tools/run_tests.py --only tests/test_foundation_l1map_remove_k32_115.py
