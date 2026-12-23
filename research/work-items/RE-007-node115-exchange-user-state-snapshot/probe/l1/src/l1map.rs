// SPDX-License-Identifier: MIT
// L1Map stand-in (VecDeque of pairs or BTreeMap), adapted from the RE-012 borrow-lend harness; size_hint added (issue 3920).
    
    use std::collections::{BTreeMap, VecDeque};
    pub struct Iter<'a, K, V> { inner: IterInner<'a, K, V> }
    pub enum IterInner<'a, K, V> {
        Small(std::collections::vec_deque::Iter<'a, (K, V)>),
        Large(std::collections::btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<(&'a K, &'a V)> {
            match &mut self.inner {
                IterInner::Small(i) => i.next().map(|(k, v)| (k, v)),
                IterInner::Large(i) => i.next(),
            }
        }
    }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            let mut vec: Vec<(K, V)> = iter.into_iter().collect();
            vec.sort_by(|(a, _), (b, _)| a.cmp(b));
            vec.dedup_by(|a, b| if a.0 == b.0 { std::mem::swap(a, b); true } else { false });
            if vec.len() > 64 { L1Map::Large(vec.into_iter().collect()) } else { let mut d = VecDeque::from(vec); d.shrink_to_fit(); L1Map::Small(d) }
        }
    }
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub struct IterMut<'a, K, V> { inner: Inner<'a, K, V> }
    pub enum Inner<'a, K, V> {
        Small(std::collections::vec_deque::IterMut<'a, (K, V)>),
        Large(std::collections::btree_map::IterMut<'a, K, V>),
    }
    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        fn next(&mut self) -> Option<(&'a K, &'a mut V)> {
            match &mut self.inner {
                Inner::Small(i) => i.next().map(|(k, v)| (&*k, v)),
                Inner::Large(i) => i.next(),
            }
        }
        #[cfg(not(no_size_hint))]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match &self.inner {
                Inner::Small(i) => i.size_hint(),
                Inner::Large(i) => i.size_hint(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.iter().map(|(_, v)| v)
        }
        pub fn iter(&self) -> Iter<'_, K, V> {
            let inner = match self {
                L1Map::Small(d) => IterInner::Small(d.iter()),
                L1Map::Large(t) => IterInner::Large(t.iter()),
            };
            Iter { inner }
        }
        pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
            let inner = match self {
                L1Map::Small(d) => Inner::Small(d.iter_mut()),
                L1Map::Large(t) => Inner::Large(t.iter_mut()),
            };
            IterMut { inner }
        }
    }
    
