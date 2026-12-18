//! Stand-in owners of a u64-keyed `L1Map` field at offset 0x20 (RE-012, node #115 0x2caccd0 / 0x2cacbe0).
//! The map source is the unchanged `l1_map.rs` of RE-001-node115-alt-l1map-insert. Value types are
//! layout stand-ins: only their size and alignment reach the compiled code (12/4 and 32/8 bytes).
//! One module per owner keeps each wrapper in its own codegen unit, so `VecDeque::binary_search_by`
//! stays out of line, as in #115.
#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
pub mod l1_map;

pub mod v12 {
    use crate::l1_map::L1Map;
    #[repr(C)]
    pub struct Owner { pub head: [u64; 4], pub map: L1Map<u64, [u32; 3]> }
    impl Owner {
        #[inline(never)]
        pub fn get(&self, key: &u64) -> Option<&[u32; 3]> { self.map.get(key) }
    }
}

pub mod v32 {
    use crate::l1_map::L1Map;
    #[repr(C)]
    pub struct Owner { pub head: [u64; 4], pub map: L1Map<u64, [u64; 4]> }
    impl Owner {
        #[inline(never)]
        pub fn get(&self, key: &u64) -> Option<&[u64; 4]> { self.map.get(key) }
    }
}
