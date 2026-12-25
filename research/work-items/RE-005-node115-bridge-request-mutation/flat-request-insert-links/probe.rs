use std::collections::{BTreeMap, VecDeque};

#[repr(C)]
pub struct Row {
    key: [u64; 4],
    leading: [u64; 5],
    nested: Nested,
}
pub enum Nested {
    Flat(VecDeque<([u64; 4], [u64; 8])>),
    Tree(BTreeMap<[u64; 4], [u64; 8]>),
}
const _: () = assert!(size_of::<Row>() == 104);

pub static INSERT: fn(&mut VecDeque<Row>, usize, Row) -> &mut Row = VecDeque::insert_mut;
