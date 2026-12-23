//! Readers of profiled locks whose protected value starts with an L1Map.
use crate::l1map::L1Map;
use crate::lock::{Id, Lock, Site, scope};
use std::hint::black_box;

/// 0x68-byte value: an L1Map from a 20-byte, four-aligned key to a u32, then opaque words.
#[repr(C)]
pub struct Holders {
    pub map: L1Map<[u32; 5], u32>,
    pub opaque: [u64; 9],
}
const _: () = assert!(std::mem::size_of::<Holders>() == 0x68);

#[inline(never)]
pub fn r_4fc4e60(id: &Id, l: &Lock<Holders>, value: &u32, site: &Site) -> bool {
    scope(id, move || {
        let lock = l;
        let from = value;
        let site = *site;
        let allow = lock.enabled;
        let value = *from;
        lock.timed(allow, &site, move |g| g.map.iter().any(|(_, v)| *v == value))
    })
}

/// Stand-in for the out-of-line Vec::from_iter instances 0x5acc1a0 and 0x5accc80 (iterator passed by pointer).
#[inline(never)]
pub fn gather<I: Iterator>(it: I) -> Vec<I::Item> {
    it.collect()
}

#[inline(never)]
fn r_4fc62e0(l: &Lock<Holders>, site: Site) -> Vec<[u32; 5]> {
    l.compute_read(|g| gather(g.map.iter().filter(move |(_, v)| **v as u64 == g.opaque[0]).map(|(k, _)| *k)), site)
}
#[inline(never)]
fn r_4fc6ad0(l: &Lock<Holders>, site: Site) -> Vec<([u32; 5], u32)> {
    l.compute_read(|g| gather(g.map.iter().map(|(k, v)| (*k, *v))), site)
}
/// Outer callers keep the readers out of line, as w_4fc5780 does for r_4fc5780.
#[inline(never)]
pub fn w_4fc62e0(l: &Lock<Holders>, site: &Site) -> Vec<[u32; 5]> {
    r_4fc62e0(l, *site)
}
#[inline(never)]
pub fn w_4fc6ad0(l: &Lock<Holders>, site: &Site) -> Vec<([u32; 5], u32)> {
    r_4fc6ad0(l, *site)
}

pub fn keep() {
    black_box(r_4fc4e60 as *const ());
    black_box((w_4fc62e0 as *const (), w_4fc6ad0 as *const ()));
}
