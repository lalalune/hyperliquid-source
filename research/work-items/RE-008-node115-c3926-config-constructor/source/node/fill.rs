//! Scaffolding: other callers of shared library functions, so that these stay calls. No claim about #115 source.
use crate::*;

#[inline(never)]
pub fn addresses(set: BTreeSet<Address>, skip: u8) { for who in set.into_iter().skip(skip as usize) { black_box(who); } }
#[inline(never)]
pub fn remove(map: &mut BTreeMap<Address, Ip>, who: &Address) -> Option<Ip> { map.remove(who) }
#[inline(never)]
pub fn insert(map: &mut BTreeMap<Address, Ip>, who: Address, ip: Ip) -> Option<Ip> { map.insert(who, ip) }

#[inline(never)]
pub fn keep() {
    black_box((addresses as *const (), remove as *const (), insert as *const ()));
    black_box((l1_map::spare as *const (), node_ips::spare as *const ()));
}
