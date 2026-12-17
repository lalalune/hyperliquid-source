// MIT. Typed ownership boundary for the funding settlement position iterator.
extern crate positions;
use positions::{Positions, Slot};
use std::collections::{BTreeMap, VecDeque};
pub enum Store {
    Compact(VecDeque<(u64, Slot)>),
    Tree(BTreeMap<u64, Slot>),
}
#[export_name = "construct_positions"]
pub fn construct(store: &mut Store) -> Positions<'_> {
    match store {
        Store::Compact(rows) => Positions::Small(rows.iter_mut()),
        Store::Tree(rows) => Positions::Large(rows.iter_mut()),
    }
}
