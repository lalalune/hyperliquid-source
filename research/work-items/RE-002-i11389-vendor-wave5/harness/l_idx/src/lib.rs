#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::collections::BTreeMap;

pub enum L1<K, V> {
    Flat(Vec<(K, V)>, u64),
    Tree(BTreeMap<K, V>),
}
impl<K, V> Default for L1<K, V> {
    fn default() -> Self {
        Self::Flat(Vec::new(), 0)
    }
}

// Target 0x26f67f0 (981 B): Bucket = 64 B (0x40), V = 32 B zero-default
#[derive(Default)]
pub struct V64(pub [u64; 4]);

// Target 0x26f7480 (1,218 B): Bucket = 112 B (0x70), V = 80 B (0x50)
#[derive(Default)]
pub struct Extra16(pub u64, pub u64);

#[derive(Default)]
#[repr(C)]
pub struct VS2 {
    pub l1: L1<u64, [u64; 3]>,
    pub l2: L1<u64, [u32; 3]>,
    pub extra: Extra16,
}

// Target 0x26f6ff0 (1,158 B): Bucket = 232 B (0xe8), V = 200 B (0xc8)
#[derive(Clone, Copy, Default)]
#[repr(u32)]
pub enum Tag0 {
    #[default]
    Z = 0,
    O = 1,
}

#[repr(C)]
pub struct Part24 {
    pub a: u64,
    pub b: u64,
    pub c: Tag0,
}
impl Default for Part24 {
    fn default() -> Self {
        Self { a: 0, b: 0xf6401a, c: Tag0::Z }
    }
}

#[derive(Default)]
#[repr(C)]
pub struct V232 {
    pub p1: Part24,
    pub p2: Part24,
    pub tail: [u64; 19],
}

// Target 0x26f6360 (1,168 B): Bucket = 256 B (0x100), V = 224 B (0xe0)
#[derive(Default)]
pub struct VA162 {
    pub b: Option<[u8; 27]>,
    pub opt: Option<[u64; 15]>,
    pub l1: L1<[u64; 2], [u64; 2]>,
    pub a: Tag0,
    pub l2: L1<u64, [u64; 6]>,
}

#[inline(never)]
pub fn grow_all(
    m1: &mut IndexMap<[u8; 20], V64>,
    m3: &mut IndexMap<[u8; 20], V232>,
    m4: &mut IndexMap<[u8; 20], VS2>,
    m5: &mut IndexMap<[u8; 20], VA162>,
    k: [u8; 20],
) {
    m1.insert(k, V64::default());
    m3.insert(k, V232::default());
    m4.insert(k, VS2::default());
    m5.insert(k, VA162::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn value_layouts_match_node115_bucket_strides() {
        assert_eq!((size_of::<V64>(), align_of::<V64>()), (32, 8));
        assert_eq!((size_of::<VS2>(), align_of::<VS2>()), (80, 8));
        assert_eq!((size_of::<V232>(), align_of::<V232>()), (200, 8));
        assert_eq!((size_of::<VA162>(), align_of::<VA162>()), (224, 8));
        let v232 = V232::default();
        assert_eq!(v232.p1.b, 0xf6401a);
        assert_eq!(v232.p2.b, 0xf6401a);
    }
}
