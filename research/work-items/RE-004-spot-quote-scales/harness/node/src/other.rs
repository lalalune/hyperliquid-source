//! Other users of the same collections. In #115 their helpers have many callers and stay out of line. These
//! functions are a build device and claim nothing about the node.
use base::L1Map;
use std::collections::BTreeSet;

#[inline(never)]
pub fn set(set: &mut BTreeSet<usize>, x: usize) -> usize {
    set.insert(x);
    set.iter().filter(|k| **k > x).count() + set.clone().iter().map(|k| k ^ x).sum::<usize>()
}

#[inline(never)]
pub fn eat(set: &mut BTreeSet<usize>, x: usize) -> usize {
    std::mem::take(set).into_iter().map(|k| k ^ x).sum()
}

#[inline(never)]
pub fn flag(map: &mut L1Map<usize, u8>, x: usize) -> Option<usize> {
    let L1Map::Small(rows) = map else { return None };
    let a = rows.binary_search_by(|(k, _)| k.cmp(&x)).ok()?;
    let b = rows.binary_search_by(|(k, _)| k.cmp(&(a + x))).ok()?;
    Some(a + b)
}
