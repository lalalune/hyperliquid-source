#[cfg(not(test))]
include!("alloc.rs");
use std::collections::btree_map;
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

#[cfg(not(test))]
unsafe extern "Rust" {
    #[track_caller]
    fn overflow_event(op: u8);
}
#[unsafe(no_mangle)]
pub fn spot(rows: Iter<u64, [u64; 3]>, include_hold: &bool) -> Vec<(u64, u64)> {
    rows.map(|(key, v)| {
        (
            *key,
            if u8::from(*include_hold) == 1 {
                v[0]
            } else {
                available(v)
            },
        )
    })
    .collect()
}
#[unsafe(no_mangle)]
pub static POINTER: fn(Iter<'static, u64, [u64; 3]>, &'static bool) -> Vec<(u64, u64)> = spot;

fn available(v: &[u64; 3]) -> u64 {
    v[0].checked_sub(v[1]).unwrap_or_else(|| {
        unsafe { overflow_event(0) };
        0
    })
}
#[unsafe(no_mangle)]
pub fn totals(rows: Iter<u64, [u64; 3]>) -> Vec<(u64, u64)> {
    rows.map(|(k, v)| (*k, v[0])).collect()
}

#[cfg(test)]
static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
unsafe fn overflow_event(kind: u8) {
    assert_eq!(kind, 0);
    COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[test]
fn hold_and_storage_boundaries() {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::atomic::Ordering::Relaxed;
    let mut rows = VecDeque::with_capacity(4);
    rows.push_back((0, [0, 0, 0]));
    rows.extend([(1, [7, 2, 9]), (2, [7, 7, 9]), (3, [7, 8, 9])]);
    rows.pop_front();
    rows.push_back((4, [u64::MAX, 0, 9]));
    assert!(!rows.as_slices().1.is_empty());
    let tree: BTreeMap<_, _> = rows.iter().copied().collect();
    let all = vec![(1, 7), (2, 7), (3, 7), (4, u64::MAX)];
    let net = vec![(1, 5), (2, 0), (3, 0), (4, u64::MAX)];
    assert!(spot(Iter::Small(VecDeque::new().iter()), &false).is_empty());
    assert!(spot(Iter::Large(BTreeMap::new().iter()), &true).is_empty());
    assert_eq!(spot(Iter::Small(rows.iter()), &true), all);
    assert_eq!(spot(Iter::Large(tree.iter()), &true), all);
    assert_eq!(COUNT.load(Relaxed), 0);
    assert_eq!(spot(Iter::Small(rows.iter()), &false), net);
    assert_eq!(spot(Iter::Large(tree.iter()), &false), net);
    assert_eq!(COUNT.load(Relaxed), 2);
    let first = [(1, [0, 1, 0])].into_iter().collect::<BTreeMap<_, _>>();
    assert_eq!(spot(Iter::Large(first.iter()), &false), [(1, 0)]);
    assert_eq!(COUNT.load(Relaxed), 3);
}
