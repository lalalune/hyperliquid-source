//! Model of the list of open vaults a user leads, as collected by Exchange::approve_agent in node #115 (MIT).
//! Names are inferred.
extern crate base;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum L1Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1Iter<'_, K, V> {
        match self {
            L1Map::Small(rows) => L1Iter::Small(rows.iter()),
            L1Map::Large(rows) => L1Iter::Large(rows.iter()),
        }
    }
}
impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1Iter::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            L1Iter::Large(rows) => rows.next(),
        }
    }
}

#[repr(C)]
pub struct Vault { a: [u64; 4], pub name: String, b: [u64; 13], pub leader: Address, pub closed: bool }
const _: () = {
    use std::mem::{offset_of as at, size_of};
    assert!(size_of::<(Address, Vault)>() == 0xd0 && size_of::<(String, Address)>() == 0x30);
    assert!(at!(Vault, name) == 0x20 && at!(Vault, leader) == 0xa0 && at!(Vault, closed) == 0xb4);
};

/// Name and address of the open vaults `user` leads.
#[no_mangle]
pub fn open_vaults(vaults: &L1Map<Address, Vault>, user: Address) -> Vec<(String, Address)> {
    vaults.iter().filter_map(|(a, v)| if v.leader == user && !v.closed { Some((v.name.clone(), *a)) } else { None }).collect()
}

/// Another reader of the large map, as the node has many: its iterator step stays a function.
#[no_mangle]
pub fn vault_rows(a: &BTreeMap<Address, Vault>, b: &BTreeMap<Address, Vault>) {
    for r in a { black_box(r.0); }
    for r in b { black_box(r.1); }
}
/// Growth of other element types, so that the shared growth routine keeps its layout arguments.
#[no_mangle]
pub fn grow_rows(a: &mut Vec<u64>, b: &mut Vec<Address>, n: usize) {
    a.reserve(n);
    b.reserve(n);
}
