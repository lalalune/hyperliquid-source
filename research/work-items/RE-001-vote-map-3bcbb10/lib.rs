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
#[cfg(empty)]
type Key = ();
#[cfg(all(payload, not(tuple)))]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub address: [u8; 20],
    pub qty: u64,
}
#[cfg(tuple)]
type Key = ([u8; 20], u64);
#[inline(never)]
pub fn collect(m: BTreeMap<Key, Votes>) -> L1Map<Key, Votes> {
    L1Map::from_iter(m)
}
