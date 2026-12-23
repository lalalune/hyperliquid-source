#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

/// An L1Map behind a newtype: its clone is built in a temporary and then moved, as in the node.
#[derive(Clone)]
pub struct WrappedMap(pub layouts::L1Map<u64, u64>);

/// A BTreeMap behind a newtype: the node stores it before the other two fields. Its value type differs from the
/// L1Map one because the node calls two different clone_subtree functions.
#[derive(Clone)]
pub struct WrappedTree(pub layouts::BTreeMap<u64, layouts::Bytes<12>>);

/// The 0x48-byte value: 16 bytes copied (loaded before the map clones), then the two wrapped maps.
/// repr(C) keeps the node's offsets 0, 0x10 and 0x30; the field types are layout stand-ins.
#[repr(C)]
#[derive(Clone)]
pub struct Value48(pub (u64, u64), pub WrappedMap, pub WrappedTree);

copies! {
    u64_value48: u64 => crate::Value48;
}
