//! Address sets collected from small-or-large maps.
use crate::l1_map::L1Map;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// 32 bytes, the flag at +0x18.
#[derive(Clone, Copy)]
pub struct Seen {
    at: [u64; 3],
    active: bool,
}
pub type Addr = [u8; 20];

#[inline(never)]
pub fn active(m: &L1Map<Ipv4Addr, Seen>) -> BTreeSet<Ipv4Addr> {
    m.iter().filter(|(_, s)| s.active).map(|(ip, _)| *ip).collect()
}

/// The addresses of a map from user to IPv4 address.
#[inline(never)]
pub fn ips(m: &L1Map<Addr, Ipv4Addr>) -> BTreeSet<Ipv4Addr> {
    m.iter().map(|(_, ip)| *ip).collect()
}


pub fn keep() {
    #[cfg(f0)]
    std::hint::black_box(crate::fill::<0> as *const ());
    #[cfg(f1)]
    std::hint::black_box(crate::weight::fill as *const ());
}
