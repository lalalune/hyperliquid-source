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

#[unsafe(no_mangle)]
pub fn position(map: &Slots, key: u64) -> Option<usize> {
    map.get_index_of(&key)
}

#[unsafe(no_mangle)]
pub fn remove(map: &mut Slots, key: &u64) -> Option<usize> {
    map.swap_remove(key)
}

#[unsafe(no_mangle)]
pub fn pop(map: &mut Slots) -> Option<(u64, usize)> {
    map.pop()
}
