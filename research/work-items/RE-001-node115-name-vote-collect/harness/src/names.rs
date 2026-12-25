//! Rows (String, u8) of a hybrid map; the key may have at most 100 bytes.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::hint::black_box as b;

pub struct Name(pub String);
pub enum Rows {
    Small(vec_deque::IntoIter<(Name, u8)>),
    Large(btree_map::IntoIter<Name, u8>),
}
impl Iterator for Rows {
    type Item = (Name, u8);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Rows::Small(i) => i.next(),
            Rows::Large(i) => i.next(),
        }
    }
}
/// 112 bytes; its cleanup is a call that may unwind.
#[repr(u16)]
pub enum Error {
    Owned(Box<dyn std::fmt::Debug>),
    TooLong = 0x158,
    Wide([u128; 6]) = 417,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        b(self);
    }
}
impl Name {
    fn short(self) -> Result<String, Error> {
        if self.0.len() <= 100 { Ok(self.0) } else { Err(Error::TooLong) }
    }
}
const _: () = assert!(size_of::<Rows>() == 72 && size_of::<Error>() == 112);
pub type Row = (String, u8);
#[inline(never)]
pub fn checked(m: Rows) -> Result<Vec<Row>, Error> {
    m.map(|(k, v)| Ok((k.short()?, v))).collect()
}
#[inline(never)]
pub fn discard(m: Rows) {
    drop(m)
}
#[inline(never)]
pub fn checked_tree(m: Rows) -> Result<BTreeMap<String, u8>, Error> {
    m.map(|(k, v)| Ok((k.short()?, v))).collect()
}
#[inline(never)]
pub fn push(v: &mut Vec<Row>, r: Row) {
    v.push(r)
}
#[inline(never)]
pub fn more_words(v: &mut Vec<u32>, x: &[u32]) {
    v.extend_from_slice(x)
}
#[inline(never)]
pub fn keep() {
    b(more_words as *const ());
    b(checked as *const ());
    b(discard as *const ());
    b(checked_tree as *const ());
    b(push as *const ());
}
