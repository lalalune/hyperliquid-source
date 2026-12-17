//! Flat candidate descriptors consumed by 0x28a9db0. The backing slice
//! includes initialized placeholders for unused slots.
use super::{Key20, Key32, count_gate, exceeds_threshold};
use std::collections::{BTreeMap, BTreeSet};

pub struct FlatRows<'a, const N: usize> {
    pub slots: &'a [[u8; N]],
    pub head: usize,
    pub len: usize,
}

impl<'a, const N: usize> FlatRows<'a, N> {
    /// Empty input ignores head. Otherwise the target subtracts capacity
    /// at most once. Reject out-of-domain spans on the host.
    pub fn spans(&self) -> Option<(&'a [[u8; N]], &'a [[u8; N]])> {
        if self.len == 0 {
            return Some(self.slots[..0].split_at(0));
        }
        let capacity = self.slots.len();
        if self.len > capacity {
            return None;
        }
        let start = if self.head >= capacity {
            self.head - capacity
        } else {
            self.head
        };
        if start >= capacity {
            return None;
        }
        let first = self.len.min(capacity - start);
        Some((
            &self.slots[start..start + first],
            &self.slots[..self.len - first],
        ))
    }

    fn keys<const K: usize>(&self) -> Option<BTreeSet<[u8; K]>> {
        let (first, second) = self.spans()?;
        first
            .iter()
            .chain(second)
            .map(|row| row.get(..K)?.try_into().ok())
            .collect()
    }
}

/// Selected flat path for valid logical sets. None indicates an invalid
/// host descriptor reached on this path. Count rows are collected after
/// weight success, even for zero fraction.
pub fn supports_flat(
    weights: &BTreeMap<Key32, u64>,
    weighted: FlatRows<'_, 104>,
    fraction: f64,
    eligible: &BTreeSet<Key20>,
    stored_total: u64,
    counted: FlatRows<'_, 96>,
) -> Option<bool> {
    if !exceeds_threshold(weights, weighted.keys::<32>()?) {
        return Some(false);
    }
    Some(count_gate(
        fraction,
        eligible,
        stored_total,
        &counted.keys()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_wrapped_prefixes_and_lazy_validation() {
        let mut a = [[0; 104]; 3];
        let mut b = [[0; 96]; 3];
        a[2][31] = 1;
        a[0][31] = 2;
        b[2][19] = 1;
        b[0][19] = 2;
        a[0][32] = 99;
        b[0][20] = 99;
        let mut x = [0; 32];
        x[31] = 1;
        let mut y = [0; 32];
        y[31] = 2;
        let mut z = [0; 20];
        z[19] = 2;
        let weights = BTreeMap::from([(x, 2), (y, 1)]);
        let eligible = BTreeSet::from([z]);
        let check = |n, m, f| {
            supports_flat(
                &weights,
                FlatRows {
                    slots: &a,
                    head: 5,
                    len: n,
                },
                f,
                &eligible,
                2,
                FlatRows {
                    slots: &b,
                    head: 2,
                    len: m,
                },
            )
        };
        assert_eq!(check(2, 2, 0.49), Some(true));
        assert_eq!(check(2, 2, 0.5), Some(false));
        assert_eq!(check(2, 1, 0.49), Some(false));
        assert_eq!(check(1, 4, 0.0), Some(false));
        assert_eq!(check(2, 4, 0.0), None);
        assert_eq!(check(4, 2, 0.0), None);
    }

    #[test]
    fn empty_ignores_head_but_nonempty_does_not_reduce_twice() {
        let mut rows = FlatRows {
            slots: &[[0; 96]; 2],
            head: usize::MAX,
            len: 0,
        };
        assert_eq!(rows.spans(), Some((&[][..], &[][..])));
        rows.len = 1;
        rows.head = 4;
        assert!(rows.spans().is_none());
    }
}
