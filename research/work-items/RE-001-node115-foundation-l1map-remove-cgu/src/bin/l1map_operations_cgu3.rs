#![allow(dead_code)]
#[path = "../l1_map_padded.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// #115 0x4dddf70, 0x4ddf7e0 and 0x4ddfdc0 remove from a map whose value is itself an L1Map (56-byte outer rows,
// 112-byte inner rows). With codegen-units = 3 and a large l1_map unit (src/l1_map_padded.rs, see pad.py),
// L1Map::remove calls BTreeMap::remove, VecDeque::binary_search_by and wrap_copy out of line, as #115 does.
// The key and value types are layout stand-ins.
operations! {
    n13: Bytes<20> => L1Map<u64, Words<13>>;
    nb11: Bytes<20> => L1Map<Bytes<20>, Words<11>>;
}
