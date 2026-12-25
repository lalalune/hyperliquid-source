//! Vec::dedup_by bodies of node 115 at 0x3d98b40 and 0x3d9af80 (RE-008-node115-l1map-vote-dedup).
//!
//! The L1Map::from_iter source is the probe of RE-001-vote-map-3bcbb10 (lib.rs) unchanged; that
//! packet built the unit key and the (address, word) key in separate crates. Here both
//! instances are built in ONE crate, as in node 115, where their dedup_by bodies share one
//! drop_in_place::<Votes> (0x3d88200). Built alone, each crate inlines that drop into the tuple
//! drop glue and dedup_by drops whole rows instead of calling it at row+0x20.
//! All function, type, and field names are ours.

use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut v: Vec<(K, V)> = iter.into_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::pack(v)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn pack(v: Vec<(K, V)>) -> Self {
        if v.len() > 64 {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

pub type Digest = [u8; 32];
pub type Votes = (L1Map<Digest, [u64; 9]>, L1Map<(), [u64; 9]>);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub address: [u8; 20],
    pub qty: u64,
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn collect_unit(m: BTreeMap<(), Votes>) -> L1Map<(), Votes> {
    L1Map::from_iter(m)
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn collect_key(m: BTreeMap<Key, Votes>) -> L1Map<Key, Votes> {
    L1Map::from_iter(m)
}
