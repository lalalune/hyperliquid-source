// Layout witnesses only. Field types stand for the sizes in the r2a model.
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

type Row = ([u8; 20], [u64; 2]);
pub enum Map {
    Ring(VecDeque<Row>),
    Tree(BTreeMap<[u8; 20], [u64; 2]>),
}
type Reply = Option<Map>;
type Under = (Reply, Option<f64>);

#[allow(dead_code)]
struct Timed<T> {
    wait: f64,
    held: f64,
    value: T,
}

#[unsafe(no_mangle)]
pub static LAYOUT: [usize; 7] = [
    size_of::<Row>(), size_of::<Reply>(), size_of::<Under>(),
    offset_of!(Under, 0), offset_of!(Under, 1),
    size_of::<Timed<Under>>(), offset_of!(Timed<Under>, value),
];

#[unsafe(no_mangle)]
pub fn absent() -> Reply {
    None
}

#[unsafe(no_mangle)]
pub fn empty_tree() -> Reply {
    Some(Map::Tree(BTreeMap::new()))
}
