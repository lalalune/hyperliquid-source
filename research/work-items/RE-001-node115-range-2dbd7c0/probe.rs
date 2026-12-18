mod mymap;
use mymap::{L1Map, Range};
use std::ops::Bound;
type Key = [u8; 20];
type Value = [u64; 7];

pub fn address(m: &L1Map<Key, Value>, r: (Bound<Key>, Bound<Key>)) -> Range<'_, Key, Value> {
    m.range(r)
}

pub fn prefix(m: &L1Map<Key, Value>, r: std::ops::RangeToInclusive<Key>) -> Range<'_, Key, Value> {
    m.range(r)
}

use std::hint::black_box as b;
fn main() {
    b(address);
    b(prefix);
    let m: L1Map<Key, Value> = b(L1Map::Small(Default::default()));
    b(m.range(b((Bound::Excluded([0; 20]), Bound::Unbounded))));
}
