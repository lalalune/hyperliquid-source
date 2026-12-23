//! Node #115 mempool. The row models ownership and width only.
use std::collections::{
    btree_map::{OccupiedEntry, VacantEntry},
    VecDeque,
};
type Key = [u8; 32];
pub struct Row(pub Vec<u64>, pub [u64; 8], #[cfg(wider)] pub u64);
type Queue = VecDeque<(Key, Row)>;

pub enum Vacant<'a> {
    Small(&'a mut Queue, usize, Key),
    Tree(VacantEntry<'a, Key, Row>),
}

pub struct Handle<'a>(pub Occupied<'a>);
pub enum Occupied<'a> {
    Small(&'a mut Queue, usize),
    Tree(OccupiedEntry<'a, Key, Row>),
}

#[no_mangle]
pub fn install(vacant: Vacant<'_>, value: Row) -> Handle<'_> {
    Handle(match vacant {
        Vacant::Small(queue, index, key) => {
            queue.insert(index, (key, value));
            Occupied::Small(
                queue,
                if cfg!(next) {
                    index.wrapping_add(1)
                } else {
                    index
                },
            )
        }
        Vacant::Tree(entry) => Occupied::Tree(entry.insert_entry(value)),
    })
}
