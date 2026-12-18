// MIT. Static code generation probe for the single-u64 order ID hash.
// No byte-stream or multi-field keys occur in these specializations.
use indexmap::IndexMap;
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
pub struct OrderId(u64);

impl Hasher for OrderId {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }

    fn write_u64(&mut self, id: u64) {
        self.0 = id.wrapping_mul(0xf135_7aea_2e62_a9c5);
    }

    fn finish(&self) -> u64 {
        self.0.rotate_left(20)
    }
}

type Slots = IndexMap<u64, usize, BuildHasherDefault<OrderId>>;

#[inline(never)]
fn put(map: &mut Slots, id: u64, slot: usize) -> (usize, Option<usize>) {
    map.insert_full(id, slot)
}

#[no_mangle]
pub fn apply(m: &mut Slots, id: u64, ix: usize, old: &mut Option<usize>) -> usize {
    let (index, prior) = put(m, id, ix);
    *old = prior;
    index
}

#[no_mangle]
pub fn reserve(a: &mut Vec<u8>, b: &mut Vec<u64>, c: &mut Vec<u128>, n: usize) {
    a.reserve_exact(n);
    b.reserve_exact(n);
    c.reserve_exact(n);
}
#[no_mangle]
pub fn attempt(a: &mut Vec<u8>, b: &mut Vec<u64>, c: &mut Vec<u128>, n: usize) -> bool {
    a.try_reserve_exact(n).is_ok()
        && b.try_reserve_exact(n).is_ok()
        && c.try_reserve_exact(n).is_ok()
}
