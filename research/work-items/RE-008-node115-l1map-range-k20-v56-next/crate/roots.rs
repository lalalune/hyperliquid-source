pub mod mymap;
use mymap::{Entry, L1Map, Range};
use std::ops::Bound;
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct PriorityKey {
    pub priority: std::cmp::Reverse<u32>,
    pub oid: u64,
}

#[derive(Clone, Copy, Default)]
pub struct RingEntry(pub [u64; 4]);

#[derive(Default)]
pub struct Level {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub first_normal: Option<usize>,
    pub ring: VecDeque<RingEntry>,
    pub priorities: L1Map<PriorityKey, usize>,
    pub total_sz: u64,
    pub count: usize,
}
const _: [(); 0x80] = [(); std::mem::size_of::<Level>()];

pub fn or_default(e: Entry<'_, i64, Level>) -> &mut Level {
    e.or_default()
}
pub fn entry(m: &mut L1Map<i64, Level>, k: i64) -> Entry<'_, i64, Level> {
    m.entry(k)
}
pub fn pentry(m: &mut L1Map<PriorityKey, usize>, k: PriorityKey) -> Entry<'_, PriorityKey, usize> {
    m.entry(k)
}
pub fn pinsert(m: &mut L1Map<PriorityKey, usize>, k: PriorityKey, v: usize) -> Option<usize> {
    m.insert(k, v)
}
pub fn premove(m: &mut L1Map<PriorityKey, usize>, k: &PriorityKey) -> Option<usize> {
    m.remove(k)
}
pub fn lremove(m: &mut L1Map<i64, Level>, k: &i64) -> Option<Level> {
    m.remove(k)
}
pub fn prange(m: &L1Map<PriorityKey, usize>, r: (Bound<PriorityKey>, Bound<PriorityKey>)) -> Range<'_, PriorityKey, usize> {
    m.range(r)
}
pub fn prange_next<'a>(r: &mut Range<'a, PriorityKey, usize>) -> Option<(&'a PriorityKey, &'a usize)> {
    r.next()
}

pub type K20 = [u8; 20];
pub type V56 = [u64; 7];
pub fn krange<'a>(m: &'a L1Map<K20, V56>, r: (Bound<K20>, Bound<K20>)) -> Range<'a, K20, V56> {
    m.range(r)
}
pub fn krange_next<'a>(r: &mut Range<'a, K20, V56>) -> Option<(&'a K20, &'a V56)> {
    r.next()
}
