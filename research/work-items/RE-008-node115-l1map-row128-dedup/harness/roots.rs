//! Node 115 Vec<(u64, Row128)>::dedup_by (0x2318d90, 721 B) as called by an L1Map builder from a sorted Vec
//! (0x2dafe60). Project-authored, MIT. Row128 is a layout stand-in: u64 key, 120-byte value whose drop frees a
//! String at row+0x18. L1Map follows RE-008-node115-l1map-row208-dedup.
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

#[repr(C)]
pub struct Row128 {
    pub a: [u64; 2],
    pub name: String,
    pub c: [u64; 10],
}

#[inline(never)]
fn l1map_from_vec(mut vec: Vec<(u64, Row128)>) -> L1Map<u64, Row128> {
    vec.sort_by(|(a, _), (b, _)| a.cmp(b));
    vec.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
    L1Map::from_sorted_vec(vec)
}

#[inline(never)]
pub fn wrap_a(v: Vec<(u64, Row128)>) -> L1Map<u64, Row128> {
    l1map_from_vec(v)
}

#[inline(never)]
pub fn wrap_b(v: Vec<(u64, Row128)>) -> Option<L1Map<u64, Row128>> {
    Some(l1map_from_vec(v))
}

#[inline(never)]
pub fn roots() -> [*const (); 2] {
    [wrap_a as *const (), wrap_b as *const ()]
}
