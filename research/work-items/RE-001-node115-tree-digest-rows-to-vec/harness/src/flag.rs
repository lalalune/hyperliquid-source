use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box as b;

pub type Row = (u64, bool);
pub enum Map {
    Small(VecDeque<Row>),
    Large(BTreeMap<u64, bool>),
}
pub enum Rows {
    Large(btree_map::IntoIter<u64, bool>),
    Small(vec_deque::IntoIter<Row>),
}
impl Iterator for Rows {
    type Item = Row;
    fn next(&mut self) -> Option<Row> {
        match self {
            Rows::Large(i) => i.next(),
            Rows::Small(i) => i.next(),
        }
    }
}
impl IntoIterator for Map {
    type Item = Row;
    type IntoIter = Rows;
    fn into_iter(self) -> Rows {
        match self {
            Map::Small(r) => Rows::Small(r.into_iter()),
            Map::Large(t) => Rows::Large(t.into_iter()),
        }
    }
}
pub enum Error {
    Late(u64),
    Text(Box<dyn std::fmt::Debug>, String),
}
#[repr(C)]
pub struct Bounds {
    prefix: [u64; 23],
    limit: u64,
}
#[inline(never)]
pub fn checked(m: Rows, x: &Bounds) -> Result<Vec<Row>, Error> {
    m.map(|r| if r.0 < x.limit { Ok(r) } else { Err(Error::Late(r.0)) }).collect()
}
#[cfg(c8)]
#[inline(never)]
pub fn checked_again(m: Rows, x: &Bounds) -> Result<Vec<Row>, Error> {
    m.map(|r| if r.0 <= x.prefix[3] { Ok(r) } else { Err(Error::Late(r.0 + 1)) }).collect()
}
#[cfg(c4)]
#[inline(never)]
pub fn tree(m: BTreeMap<u64, bool>) -> VecDeque<Row> {
    m.into_iter().collect()
}
#[inline(never)]
pub fn keep() {
    b(checked as *const ());
    #[cfg(c4)]
    b(tree as *const ());
    #[cfg(c8)]
    b(checked_again as *const ());
    #[cfg(c6)]
    b(std::ptr::drop_in_place::<Rows> as *const ());
}
