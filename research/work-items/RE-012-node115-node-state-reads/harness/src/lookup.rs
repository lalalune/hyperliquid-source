//! Lookup of one address. The call level between the read and the map keeps `search_tree` a call: ThinLTO lowers its
//! import limit per level.
use crate::model::L1Map;
use sampler::Address;
use std::{hint::black_box, net::Ipv4Addr};

pub fn host_of(hosts: &L1Map<Address, Ipv4Addr>, address: Address) -> Option<Ipv4Addr> {
    hosts.get(&address).copied()
}
/// Keeps this module in its own codegen unit.
#[inline(never)]
pub fn bulk(x: &[u64; 4]) {
    fill!(check(&(x, x[1])));
    fill!(check(&(x[2], x[3])));
    fill!(check(&(x[0], x)));
}
#[inline(never)]
pub fn check<T>(value: &T) {
    black_box(value);
    assert!(black_box(true));
}
