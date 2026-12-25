//! The hybrid map: a ring of rows, or a tree in the niche of the ring's capacity (32 bytes).
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> L1Map<K, V> {
    /// A tree with fewer rows than this becomes a ring again.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 32 };
    fn shrink(&mut self) {
        if let L1Map::Large(m) = self {
            if m.len() < Self::RING_ROWS {
                *self = L1Map::Small(std::mem::take(m).into_iter().collect());
            }
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            L1Map::Small(v) => {
                v.retain_mut(|(k, t)| f(k, t));
                self.shrink();
            }
            L1Map::Large(m) => {
                m.retain(f);
                self.shrink();
            }
        }
    }
}
