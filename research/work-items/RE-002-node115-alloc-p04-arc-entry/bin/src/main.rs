#![allow(dead_code)]
//! L1Map operations for a 32-byte key and an Arc value (rebuild module of RE-001-node115-alt-l1map-ops). Compared
//! function: BTreeMap VacantEntry::insert_entry, reached from the L1Map insert 0x57e69b0 of the consensus RPC
//! transaction store. The Arc payload type comes from the upstream crate (see ../../up/src/lib.rs).
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

operations! {
    a32: Bytes<32> => std::sync::Arc<arc_entry_up::Inner>;
}
