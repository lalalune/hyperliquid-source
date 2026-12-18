use rayon::prelude::*;

pub struct Key(pub [u8; 20]);

pub fn gather<T: Send>(items: Vec<Option<T>>) -> Vec<T> {
    items.into_par_iter().filter_map(|x| x).collect()
}

pub fn roots() {
    std::hint::black_box(gather::<Entry> as fn(_) -> _);
    std::hint::black_box(gather::<Key> as fn(_) -> _);
}

#[repr(C)]
pub struct Entry(pub [u64; 3], pub Choice);
pub enum Choice {
    First,
    Second,
    Full(String, Vec<Row>, u64),
}
#[repr(C)]
pub struct Row(pub Rows, pub [u64; 7]);
pub enum Rows {
    Flat(std::collections::VecDeque<(u64, [u64; 3])>),
    Tree(std::collections::BTreeMap<u64, [u64; 3]>),
}
const _: () = {
    assert!(size_of::<Entry>() == 80);
    assert!(size_of::<Row>() == 88);
};
