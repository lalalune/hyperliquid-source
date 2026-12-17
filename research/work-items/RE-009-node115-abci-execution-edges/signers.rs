#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map, hint::black_box};
type Address = [u8; 20];
#[repr(C)]
// The tree and packed ring paths both compare the 20 bytes beginning at value +60.
struct Value {
    opaque: [u32; 15],
    signer: Address,
    tail: u64,
}
#[repr(C)]
pub struct Keys {
    prefix: [u64; 26],
    map: L1Map<Address, Value>,
}
const _: () = assert!(size_of::<(Address, Value)>() == 0x70 && size_of::<Value>() == 0x58);
#[inline(always)]
pub fn lookup(keys: &Keys, signer: &Address) -> Option<Address> {
    let mut items = scan(&keys.map);
    loop {
        let Some((k, v)) = items.next() else {
            break None;
        };
        if v.signer == *signer {
            break Some(*k);
        }
    }
}
#[inline(never)]
pub fn privileged(keys: &Keys, chain: u8, signer: &Address) -> bool {
    lookup(keys, signer).is_some_and(|a| bridge::chain(chain).contains(&a))
}
#[inline(never)]
fn step<'a>(i: &mut btree_map::Iter<'a, Address, Value>) -> Option<(&'a Address, &'a Value)> {
    i.next()
}
struct Rows<'a>(l1_map::Iter<'a, Address, Value>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Address, &'a Value);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            l1_map::Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            l1_map::Iter::Large(rows) => step(rows),
        }
    }
}
fn scan(m: &L1Map<Address, Value>) -> Rows<'_> {
    Rows(m.iter())
}
fn main() {
    black_box(lookup as *const ());
    black_box(privileged as *const ());
}
