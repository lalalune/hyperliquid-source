//! Lists copied out of small-or-large maps.
use crate::l1_map::L1Map;
use std::net::Ipv4Addr;

#[derive(Clone, Copy)]
pub struct Seen {
    at: u64,
    active: bool,
}
pub type Addr = [u8; 20];

#[inline(never)]
pub fn active(m: &L1Map<Ipv4Addr, Seen>) -> Vec<Ipv4Addr> {
    m.iter().filter(|(_, s)| s.active).map(|(ip, _)| *ip).collect()
}

#[inline(never)]
pub fn pairs(m: &L1Map<Addr, Addr>) -> Vec<(Addr, Addr)> {
    m.iter().map(|(a, b)| (*a, *b)).collect()
}
