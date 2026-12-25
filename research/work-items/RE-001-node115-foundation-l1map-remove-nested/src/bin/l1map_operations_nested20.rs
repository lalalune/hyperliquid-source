#![allow(dead_code)]
#[path = "../l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

// Negative control: #115 0x4dddf70, 0x4ddf7e0 and 0x4ddfdc0 remove from a map whose value is itself an L1Map
// (56-byte outer rows, 112-byte inner rows). Here BTreeMap::remove inlines into L1Map::remove; #115 calls it.
operations! {
    n13: Bytes<20> => L1Map<u64, Words<13>>;
    nb11: Bytes<20> => L1Map<Bytes<20>, Words<11>>;
}
