//! The addresses of the nodes by validator.
use crate::{L1Map, Ip};
use base::Address;
use std::collections::BTreeMap;
use std::hint::black_box;

pub struct NodeIps { rows: L1Map<Address, Ip>, b: BTreeMap<[u8; 32], ()>, c: BTreeMap<[u8; 32], ()>, tail: Tail }
impl NodeIps {
    pub fn new(rows: L1Map<Address, Ip>) -> Self { Self { rows, b: BTreeMap::new(), c: BTreeMap::new(), tail: Tail([0; 3]) } }
    pub fn get(&self, who: Address) -> Option<Ip> { self.rows.get(&who).copied() }
}
pub struct Tail([u64; 3]);
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) { black_box(&self.0); }
}

#[inline(never)]
pub fn spare(x: u64) -> u64 {
    let mut a = x;
    ten! { ten! { a = black_box(a.rotate_left(3) ^ 7919); } }
    a
}
