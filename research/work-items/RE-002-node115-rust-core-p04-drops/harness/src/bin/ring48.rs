//! VecDeque<Row>::clone for the 0x48-byte row of 0x29deff0 (16 bytes, ring-or-tree enum, 24 bytes), a
//! layout-equivalent stand-in for the node's row (project-authored, MIT). It reuses the L1Map probe sources of
//! RE-001-node115-alt-l1map-ops (its four bytes20 company rows) so the codegen units split as in that packet.
#![allow(dead_code)]
#[path = "../../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

use layouts::*;

/// Element of the inner ring: the representative type the registered clone at 0x24ee360 was built with.
type Inner = ((u64, [u64; 2]), (NonZeroU64, [u32; 3]));

/// Field at +0x10 of the 0x48-byte row: a ring or a tree (VecDeque capacity carries the niche).
#[derive(Clone)]
pub enum RingOrTree { Ring(VecDeque<Inner>), Tree(BTreeMap<Bytes<20>, (u16, u16, u16, u64)>) }

#[repr(C)]
#[derive(Clone)]
pub struct Row { head: [u64; 2], body: RingOrTree, mid: [u64; 2], last: u64 }

pub fn ring(ring: &VecDeque<Row>) -> VecDeque<Row> { ring.clone() }
pub fn inner(ring: &VecDeque<Inner>) -> VecDeque<Inner> { ring.clone() }
pub fn tree(t: &BTreeMap<Bytes<20>, (u16, u16, u16, u64)>) -> BTreeMap<Bytes<20>, (u16, u16, u16, u64)> { t.clone() }

pub fn main() {
    black_box(ring as *const ());
    black_box(inner as *const ());
    black_box(tree as *const ());
}
