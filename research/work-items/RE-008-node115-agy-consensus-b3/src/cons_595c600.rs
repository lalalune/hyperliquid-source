// MIT License. Independent clean-room reconstruction of node #115 consensus FDE 0x595c600..0x595cb29 (1,321 B):
// Tracker::max_rounds computing max keys across two L1Map<u64, V> tables (32-B and 64-B entries).
#![forbid(unsafe_code)]
use std::collections::btree_map;
use l1::L1Map;

#[repr(C)]
pub struct Tracker {
    pub map_a: L1Map<u64, [u64; 7]>,
    pub pad: u64,
    pub map_b: L1Map<u64, [u64; 3]>,
}

impl Tracker {
    #[inline(never)]
    pub fn max_rounds(&self) -> (u64, u64) {
        let b = self.map_b.iter().map(|(k, _)| k).max().copied().unwrap_or(0);
        let a = self.map_a.iter().map(|(k, _)| k).max().copied().unwrap_or(0);
        (b, a)
    }
}

#[inline(never)]
pub fn a1<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 7]>) -> Option<(&'a u64, &'a [u64; 7])> {
    it.next()
}
#[inline(never)]
pub fn a2<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 7]>) -> Option<u64> {
    it.next().map(|(k, _)| *k)
}
#[inline(never)]
pub fn a3<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 7]>) -> Option<u64> {
    it.next().map(|(_, v)| v[0])
}
#[inline(never)]
pub fn a4<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 7]>) -> Option<u64> {
    it.next().map(|(_, v)| v[1])
}
#[inline(never)]
pub fn b1<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 3]>) -> Option<(&'a u64, &'a [u64; 3])> {
    it.next()
}
#[inline(never)]
pub fn b2<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 3]>) -> Option<u64> {
    it.next().map(|(k, _)| *k)
}
#[inline(never)]
pub fn b3<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 3]>) -> Option<u64> {
    it.next().map(|(_, v)| v[0])
}
#[inline(never)]
pub fn b4<'a>(it: &mut btree_map::Iter<'a, u64, [u64; 3]>) -> Option<u64> {
    it.next().map(|(_, v)| v[1])
}

fn main() {
    use std::hint::black_box as bb;
    bb(Tracker::max_rounds as fn(_) -> _);
    bb(a1 as for<'a> fn(&mut btree_map::Iter<'a, u64, [u64; 7]>) -> Option<(&'a u64, &'a [u64; 7])>);
    bb(a2 as fn(&mut btree_map::Iter<'_, u64, [u64; 7]>) -> Option<u64>);
    bb(a3 as fn(&mut btree_map::Iter<'_, u64, [u64; 7]>) -> Option<u64>);
    bb(a4 as fn(&mut btree_map::Iter<'_, u64, [u64; 7]>) -> Option<u64>);
    bb(b1 as for<'a> fn(&mut btree_map::Iter<'a, u64, [u64; 3]>) -> Option<(&'a u64, &'a [u64; 3])>);
    bb(b2 as fn(&mut btree_map::Iter<'_, u64, [u64; 3]>) -> Option<u64>);
    bb(b3 as fn(&mut btree_map::Iter<'_, u64, [u64; 3]>) -> Option<u64>);
    bb(b4 as fn(&mut btree_map::Iter<'_, u64, [u64; 3]>) -> Option<u64>);
}
