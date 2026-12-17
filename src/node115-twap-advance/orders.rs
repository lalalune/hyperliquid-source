//! Per-user TWAP storage. The payload is still the logical advance projection.
use super::Order;
use std::collections::{BTreeMap, VecDeque};
use std::mem;

enum Storage {
    Ring(VecDeque<(u64, Order)>),
    Tree(BTreeMap<u64, Order>),
}

/// Sorted by unsigned order ID. Only new keys can promote a full ring.
pub struct UserOrders(Storage);

impl Default for UserOrders {
    fn default() -> Self {
        Self(Storage::Ring(VecDeque::new()))
    }
}

impl UserOrders {
    pub fn len(&self) -> usize {
        match &self.0 {
            Storage::Ring(q) => q.len(),
            Storage::Tree(t) => t.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, key: &u64) -> Option<&Order> {
        match &self.0 {
            Storage::Ring(q) => Some(&q[q.binary_search_by(|x| x.0.cmp(key)).ok()?].1),
            Storage::Tree(t) => t.get(key),
        }
    }

    pub fn get_mut(&mut self, key: &u64) -> Option<&mut Order> {
        match &mut self.0 {
            Storage::Ring(q) => {
                let i = q.binary_search_by(|x| x.0.cmp(key)).ok()?;
                Some(&mut q[i].1)
            }
            Storage::Tree(t) => t.get_mut(key),
        }
    }

    pub fn contains_key(&self, key: &u64) -> bool {
        self.get(key).is_some()
    }

    pub fn values(&self) -> impl Iterator<Item = &Order> {
        let (ring, tree) = match &self.0 {
            Storage::Ring(q) => (Some(q), None),
            Storage::Tree(t) => (None, Some(t)),
        };
        ring.into_iter()
            .flatten()
            .map(|x| &x.1)
            .chain(tree.into_iter().flat_map(BTreeMap::values))
    }

    pub fn insert(&mut self, key: u64, order: Order) -> Option<Order> {
        let q = match &mut self.0 {
            Storage::Tree(t) => return t.insert(key, order),
            Storage::Ring(q) => q,
        };
        // 0x4dd1934 and 0x4dd79a4 test the search result before growing.
        match q.binary_search_by(|x| x.0.cmp(&key)) {
            Ok(i) => Some(mem::replace(&mut q[i].1, order)),
            Err(i) if q.len() < 64 => {
                q.insert(i, (key, order));
                None
            }
            Err(_) => {
                let mut t = BTreeMap::from_iter(mem::take(q));
                let old = t.insert(key, order);
                self.0 = Storage::Tree(t);
                old
            }
        }
    }

    pub fn remove(&mut self, key: &u64) -> Option<Order> {
        match &mut self.0 {
            Storage::Ring(q) => {
                let i = q.binary_search_by(|x| x.0.cmp(key)).ok()?;
                q.remove(i).map(|x| x.1)
            }
            Storage::Tree(t) => {
                let old = t.remove(key);
                // 0x4ddfbff and 0x4dde61f compare the post-removal length.
                if t.len() < 32 {
                    self.0 = Storage::Ring(mem::take(t).into_iter().collect());
                }
                old
            }
        }
    }
}

impl std::ops::Index<&u64> for UserOrders {
    type Output = Order;
    fn index(&self, key: &u64) -> &Order {
        self.get(key).expect("missing TWAP order")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Moment;

    fn order(total: u64) -> Order {
        Order {
            total,
            filled: 0,
            duration: 60.0,
            counter: 0,
            due: Moment::new(1, 0, 0).unwrap(),
        }
    }

    #[test]
    fn replacement_at_capacity_and_post_take_boundaries() {
        let mut m = UserOrders::default();
        for key in (0..64).rev() {
            assert!(m.insert(key, order(key)).is_none());
        }
        assert_eq!(m.insert(17, order(170)).unwrap().total, 17);
        assert!(matches!(m.0, Storage::Ring(_)));
        assert!(m.insert(u64::MAX, order(99)).is_none());
        assert!(matches!(m.0, Storage::Tree(_)));
        assert_eq!(m.insert(17, order(171)).unwrap().total, 170);
        for key in 31..64 {
            assert_eq!(m.remove(&key).unwrap().total, key);
        }
        assert_eq!(m.len(), 32);
        assert!(m.remove(&31).is_none());
        assert!(matches!(m.0, Storage::Tree(_)));
        assert_eq!(m.remove(&0).unwrap().total, 0);
        assert_eq!(m.len(), 31);
        assert!(matches!(m.0, Storage::Ring(_)));
        assert_eq!(m[&17].total, 171);
        assert_eq!(m[&u64::MAX].total, 99);
    }

    #[test]
    fn split_ring_and_repeated_tree_transitions_preserve_sorted_values() {
        let mut m = UserOrders::default();
        let mut reference = BTreeMap::new();
        for cycle in 0..16 {
            for i in 0..80 {
                let key = (i * 37 + cycle) % 80;
                let total = cycle * 100 + key;
                assert_eq!(
                    m.insert(key, order(total)).map(|o| o.total),
                    reference.insert(key, total)
                );
            }
            assert!(matches!(m.0, Storage::Tree(_)));
            for i in 0..56 {
                let key = (i * 13 + cycle) % 80;
                assert_eq!(m.remove(&key).map(|o| o.total), reference.remove(&key));
            }
            for key in 80..96 {
                m.insert(key, order(key));
                reference.insert(key, key);
                let first = *reference.first_key_value().unwrap().0;
                assert_eq!(m.remove(&first).map(|o| o.total), reference.remove(&first));
            }
            let Storage::Ring(q) = &m.0 else { panic!() };
            assert!(!q.as_slices().1.is_empty());
            for key in 0..96 {
                assert_eq!(m.get(&key).map(|o| o.total), reference.get(&key).copied());
                if let Some(v) = reference.get_mut(&key) {
                    *v += 1;
                    m.get_mut(&key).unwrap().total += 1;
                }
            }
            assert!(m.values().map(|o| o.total).eq(reference.values().copied()));
            for key in 80..96 {
                assert_eq!(m.remove(&key).map(|o| o.total), reference.remove(&key));
            }
        }
    }
}
