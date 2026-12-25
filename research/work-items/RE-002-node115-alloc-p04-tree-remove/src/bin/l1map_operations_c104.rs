#![allow(dead_code)]
//! One L1Map row layout of RE-001-node115-alt-l1map-ops: an 8-byte key and a 104-byte value whose byte at offset 34
//! is a bool (two values, so 2 is free for None). The types are layout stand-ins. The release profile of this packet
//! uses six codegen units (see README.md).
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

operations! {
    c104: u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>;
}
