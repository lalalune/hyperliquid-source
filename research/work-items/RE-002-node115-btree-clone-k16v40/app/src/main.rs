#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// 16-byte Copy key (layout model: two words, compared lexicographically).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K(pub [u64; 2]);

/// 40-byte value whose derived Clone copies each field (layout model; field types are not identified).
#[derive(Clone)]
pub struct V {
    pub f: bool,
    pub a: Option<u64>,
    pub b: u64,
    pub c: f64,
    pub g: Option<u8>,
}

pub fn dup(m: &BTreeMap<K, V>) -> BTreeMap<K, V> {
    m.clone()
}

fn main() {
    let m: &BTreeMap<K, V> = black_box(Box::leak(Box::new(BTreeMap::new())));
    black_box(dup(m));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn layout_matches_node115_leaf() {
        assert_eq!(size_of::<K>(), 16);
        assert_eq!(size_of::<V>(), 40);
        assert_eq!(offset_of!(V, a), 0);
        assert_eq!(offset_of!(V, b), 0x10);
        assert_eq!(offset_of!(V, c), 0x18);
        assert_eq!(offset_of!(V, g), 0x20);
        assert_eq!(offset_of!(V, f), 0x22);
    }
}
