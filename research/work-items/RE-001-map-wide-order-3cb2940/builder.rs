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
    sort(&mut pairs);
    if pairs.array_windows().any(|[a, b]| a.0 == b.0) {
        return None;
    }
    Some(SmallMap::from_sorted(pairs))
}
use std::cmp::Ordering;

#[cold]
#[inline(never)]
fn order_large<T>(rows: &mut [T], compare: &mut &mut impl FnMut(&T,&T) -> Ordering) {
    rows.sort_by(compare);
}

fn by_key<K: Ord, V>() -> impl FnMut(&(K,V), &(K,V)) -> Ordering {
    |a,b| a.0.cmp(&b.0)
}

pub fn order<K: Ord, V>(pairs: &mut [(K,V)]) {
    order_large(pairs, &mut &mut by_key());
}

#[inline(always)]
fn sort<K: Ord, V>(pairs: &mut [(K,V)]) {
    let mut cmp = by_key();
    let mut compare = &mut cmp;
    if pairs.len() < 2 { return; }
    std::hint::cold_path();
    if pairs.len() <= 20 {
        pairs.sort_by(|a,b| a.0.cmp(&b.0));
    } else {
        order_large(pairs, &mut compare);
    }
}
