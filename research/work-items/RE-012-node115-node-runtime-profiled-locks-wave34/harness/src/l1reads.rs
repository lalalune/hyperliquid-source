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

pub fn keep() {
    black_box(r_4fc4e60 as *const ());
}
