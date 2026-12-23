//! VecDeque<Row>::clone company for the 0x38-byte row ((u64, u64, u64, u64), (bool, u64, f64, u16, ())), a
//! layout-equivalent stand-in for the node's row (project-authored, MIT). It reuses the L1Map probe sources of
//! RE-001-node115-alt-l1map-ops (its four bytes20 company rows) so the codegen units split as in that packet.
#![allow(dead_code)]
#[path = "../../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

copies! {
    mw2: Bytes<20> => (L1Map<u64, u64>, Words<2>);
    b4: Bytes<20> => [u8; 4];
    q4: (u64, u64, u64, u64) => (bool, u64, f64, u16, ());
    a3: Bytes<20> => AddressChoice;
    a3q: Bytes<20> => Pair<AddressChoice, u32>;
}
