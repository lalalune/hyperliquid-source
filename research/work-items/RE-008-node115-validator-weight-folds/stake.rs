//! RE-008 #3926. Static probe for both validator_stakes.rs sums.
//! Map/iterator adapted from RE-008-node115-consensus-staking-logic-byte-matches/logic.rs (MIT).
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }
}
type Key = [u8; 20];
type Stakes = L1Map<Key, u64>;
#[inline(never)]
fn lookup_ring(v: &VecDeque<(Key, u64)>, k: &Key) -> Result<usize, usize> {
    v.binary_search_by(|e| e.0.cmp(k))
}
struct Selected<'a> {
    keys: std::collections::btree_set::Iter<'a, Key>,
    stakes: &'a Stakes,
    // The final word is initialized by the caller and copied but never read here.
    _source: &'a &'a BTreeSet<Key>,
}
impl Iterator for Selected<'_> {
    type Item = u64;
    #[inline]
    fn next(&mut self) -> Option<u64> {
        loop {
            let k = self.keys.next()?;
            let s = match self.stakes {
                L1Map::Small(d) => lookup_ring(d, k).ok().and_then(|i| d.get(i)).map(|e| &e.1),
                L1Map::Large(t) => t.get(k),
            };
            if let Some(n) = s {
                return Some(*n);
            }
        }
    }
}
#[inline(never)]
#[track_caller]
fn sat_sum<I: Iterator<Item = u64>>(iter: I) -> u64 {
    let mut sum = 0u64;
    for n in iter {
        #[cfg(control)]
        {
            sum = sum.saturating_add(n);
        }
        #[cfg(not(control))]
        {
            // Same overflow idiom as src/node115-consensus/src/proposer/history.rs.
            let (next, overflow) = sum.overflowing_add(n);
            sum = if overflow {
                sum.saturating_add(n)
            } else {
                next
            };
        }
    }
    sum
}
#[no_mangle]
pub fn quorum(stakes: &Stakes, validators: &BTreeSet<Key>) -> bool {
    let signed = sat_sum(Selected {
        keys: validators.iter(),
        stakes,
        _source: &validators,
    });
    let total = sat_sum(
        match stakes {
            L1Map::Small(d) => L1Iter::Small(d.iter()),
            L1Map::Large(t) => L1Iter::Large(t.iter()),
        }
        .map(|(_, v)| *v),
    );
    u128::from(signed) * 3 > u128::from(total) * 2
}
// Additional uses to keep the standard tree step shared.
#[no_mangle]
pub fn advance(i: &mut std::collections::btree_set::Iter<'_, Key>) -> Option<Key> {
    i.next().copied()
}
#[no_mangle]
pub fn pair<'a>(i: &mut std::collections::btree_set::Iter<'a, Key>) -> Option<(&'a Key, &'a Key)> {
    Some((i.next()?, i.next()?))
}
