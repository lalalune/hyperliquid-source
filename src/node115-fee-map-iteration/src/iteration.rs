//! Borrow both observed map forms without flattening their entries.
use alloc::collections::{btree_map, vec_deque};

type Key = [u8; 20];

pub enum FeeIter<'a> {
    Ring(vec_deque::Iter<'a, (Key, f64)>),
    Tree(btree_map::Iter<'a, Key, f64>),
}

impl<'a> Iterator for FeeIter<'a> {
    type Item = (&'a Key, &'a f64);

    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}

impl FeeIter<'_> {
    /// Consume the remaining entries in native order, including after a partial walk.
    pub fn post_gate_sum(self) -> (f64, bool) {
        super::fold_values(self.map(|(_, value)| *value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::{BTreeMap, VecDeque};

    #[test]
    fn wrapped_resume_and_exhaustion() {
        let mut rows = VecDeque::with_capacity(3);
        for i in 0..rows.capacity() {
            rows.push_back(([i as u8; 20], 0.0));
        }
        rows.pop_front();
        rows.push_back(([99; 20], 1.0));
        assert!(!rows.as_slices().1.is_empty());
        let mut iter = FeeIter::Ring(rows.iter());
        assert_eq!(iter.next(), Some((&[1; 20], &0.0)));
        assert_eq!(iter.by_ref().last(), Some((&[99; 20], &1.0)));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.post_gate_sum().0.to_bits(), (-0.0f64).to_bits());
        assert_eq!(FeeIter::Ring(rows.iter()).post_gate_sum(), (1.0, true));
    }

    #[test]
    fn tree_order_changes_one_ulp_decision() {
        let mut rows = BTreeMap::new();
        for i in (0..64).rev() {
            rows.insert([i; 20], if i < 2 { 2f64.powi(-53) } else { 0.0 });
        }
        rows.insert([63; 20], 1.0);
        let mut iter = FeeIter::Tree(rows.iter());
        for i in 0..64 {
            assert_eq!(iter.next().unwrap().0, &[i; 20]);
        }
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
        assert_eq!(
            FeeIter::Tree(rows.iter()).post_gate_sum(),
            (1.0 + f64::EPSILON, false)
        );
        let mut remaining = FeeIter::Tree(rows.iter());
        remaining.next();
        assert_eq!(remaining.post_gate_sum(), (1.0, true));
    }
}
