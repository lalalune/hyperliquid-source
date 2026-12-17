use super::SmallMap;
use std::collections::VecDeque;

impl<K: Ord, V> SmallMap<K, V> {
    #[inline]
    fn from_sorted(pairs: Vec<(K, V)>) -> Self {
        if pairs.len() > 64 {
            SmallMap::Large(pairs.into_iter().collect())
        } else {
            let mut small = VecDeque::from(pairs);
            small.shrink_to_fit();
            SmallMap::Small(small)
        }
    }
}

/// `None` if two pairs have the same key.
pub fn build<K: Ord, V>(mut pairs: Vec<(K, V)>) -> Option<SmallMap<K, V>> {
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    Some(SmallMap::from_sorted(pairs))
}
