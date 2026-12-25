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
#[cfg(c9)]
#[inline(never)]
pub fn from_map(m: Map, x: &Bounds) -> Result<Vec<Row>, Error> {
    checked(m.into_iter(), x)
}
#[cfg(c3)]
#[inline(never)]
pub fn walk(m: Map, n: u64) -> u64 {
    let mut s = 0u64;
    for (k, v) in m {
        s ^= k + v as u64;
        if s == n {
            break;
        }
    }
    s
}
#[inline(never)]
pub fn keep() {
    b(checked as *const ());
    #[cfg(c3)]
    b(walk as *const ());
    #[cfg(c9)]
    b(from_map as *const ());
}
