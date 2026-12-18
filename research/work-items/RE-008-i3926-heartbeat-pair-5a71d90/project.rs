use super::status::{Key, Row};
use base::l1_map::L1Map;
use std::collections::{BTreeSet, VecDeque, btree_set};
type Map = L1Map<Key, Row>;
type Sample = (Key, f64);
type Samples = L1Map<Key, f64>;
#[repr(C)]
pub struct Owner {
    result: Option<Samples>,
    pad: [u8; 0x148 - std::mem::size_of::<Option<Samples>>()],
    map: Map,
}
struct Found<'a>(btree_set::Iter<'a, Key>, &'a Map);

#[inline(never)]
fn hit(map: &mut &mut &Map, key: &Key) -> Option<Sample> {
    let row = map.get(key)?;
    Some((*key, base::nonnegative(row.tracker.value())))
}

impl Iterator for Found<'_> {
    type Item = Sample;
    #[inline]
    fn next(&mut self) -> Option<Sample> {
        let mut map = &mut self.1;
        self.0.find_map(|k| hit(&mut map, k))
    }
}
#[inline(never)]
fn compact(rows: &mut Vec<Sample>) {
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            b.1 = a.1;
            true
        } else {
            false
        }
    });
}
#[inline(never)]
#[unsafe(no_mangle)]
fn batch(found: Found) -> Samples {
    let mut rows: Vec<_> = found.collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    compact(&mut rows);
    if rows.len() > 64 {
        Samples::Large(rows.into_iter().collect())
    } else {
        let mut q = VecDeque::from(rows);
        q.shrink_to_fit();
        Samples::Small(q)
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
fn consume(owner: &mut Owner, rows: Samples) -> [u32; 3] {
    owner.result = Some(rows);
    std::hint::black_box([0; 3])
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn producer(owner: &mut Owner, keys: &BTreeSet<Key>) {
    let rows = batch(Found(keys.iter(), &owner.map));
    consume(owner, rows);
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Row>() == 104);
    assert!(offset_of!(Owner, map) == 0x148);
    assert!(size_of::<Found>() == 80);
    assert!(offset_of!(Found, 1) == 72);
    assert!(size_of::<Sample>() == 32);
    assert!(offset_of!(Sample, 1) == 24);
    assert!(size_of::<Option<Sample>>() == 40);
};
