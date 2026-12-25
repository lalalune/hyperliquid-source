//! Row references of a tree with 20-byte keys and 88-byte values.
use crate::map::Address;
use std::collections::BTreeMap;
use std::hint::black_box;
pub type Book = BTreeMap<Address, [u64; 11]>;
#[inline(never)]
pub fn second(m: &Book) -> u64 {
    let v: Vec<(&Address, &[u64; 11])> = m.iter().collect();
    black_box((&v, 1u8));
    v.len() as u64 + 1
}
