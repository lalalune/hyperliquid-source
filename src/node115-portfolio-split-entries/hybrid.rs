//! Preserve the representation of an untouched seed, including a small tree.
//! Rows must be valid sorted unique-key maps as in the consumed descriptors.
use node115_base::l1_map::L1Map;

pub type Balances = L1Map<u64, u64>;

/// The observer receives the diagnostic code (EDI at 0x3f10e0a) before the
/// saturated write. Its return models normal return from the node's hook.
/// No logging, panic policy or native pointer layout is assumed.
pub fn split(
    input: L1Map<u64, i64>,
    mut positive: Balances,
    mut report: impl FnMut(u8),
) -> (Balances, Balances) {
    let mut negative = Balances::new();
    for (&key, &quantity) in &input {
        if quantity < 0 {
            negative.insert(key, quantity.saturating_abs() as u64);
        } else if quantity > 0 {
            let Some(scaled) = (quantity as u64).checked_mul(100) else {
                continue;
            };
            let cell = positive.entry(key).or_default();
            let old = *cell;
            if old.checked_add(scaled).is_none() {
                report(0);
            }
            *cell = old.saturating_add(scaled);
        }
    }
    (negative, positive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec::Vec;

    fn one(key: u64, quantity: i64) -> L1Map<u64, i64> {
        L1Map::Small([(key, quantity)].into())
    }

    #[test]
    fn lookup_changes_storage_even_on_hit_but_refused_product_skips_it() {
        let limit = (u64::MAX / 100) as i64;
        for (len, q, small) in [
            (31, limit + 1, false),
            (31, 0, false),
            (31, -1, false),
            (31, limit, true),
            (32, limit, false),
        ] {
            let seed = Balances::Large((0..len).map(|k| (k, 15)).collect());
            let (_, out) = split(one(0, q), seed, |_| panic!("unexpected diagnostic"));
            assert_eq!(matches!(out, Balances::Small(_)), small);
            assert_eq!(out.get(&0), Some(&if q == limit { u64::MAX } else { 15 }));
        }
    }

    #[test]
    fn promotion_requires_miss_at_capacity() {
        for (len, key, large) in [(63, 99, false), (64, 63, false), (64, 99, true)] {
            let seed = Balances::Small((0..len).map(|k| (k, 1)).collect());
            let (_, out) = split(one(key, 1), seed, |_| unreachable!());
            assert_eq!(matches!(out, Balances::Large(_)), large);
            assert_eq!(out.get(&key), Some(&if key < len { 101 } else { 100 }));
        }
        for n in [64, 65] {
            let tree = L1Map::Large((0..n).map(|k| (k, -1)).collect());
            let (out, _) = split(tree, Balances::new(), |_| unreachable!());
            assert_eq!(out.len(), n as usize);
            assert_eq!(matches!(out, Balances::Large(_)), n == 65);
            assert!(
                out.iter()
                    .enumerate()
                    .all(|(i, (&k, &v))| k == i as u64 && v == 1)
            );
        }
    }

    #[test]
    fn both_ring_spans_report_only_addition_carry() {
        let mut rows = VecDeque::with_capacity(4);
        rows.push_back((0, 0));
        rows.push_back((1, 1));
        rows.pop_front();
        rows.extend([(2, i64::MIN), (3, 1), (4, 1)]);
        assert_eq!(rows.as_slices().1, &[(4, 1)]);
        let seed = Balances::Small([(1, u64::MAX - 99), (3, u64::MAX - 100), (4, u64::MAX)].into());
        let mut reports = Vec::new();
        let (neg, pos) = split(L1Map::Small(rows), seed, |code| reports.push(code));
        assert_eq!(reports, [0, 0]);
        assert_eq!(neg.get(&2), Some(&(i64::MAX as u64)));
        for key in [1, 3, 4] {
            assert_eq!(pos.get(&key), Some(&u64::MAX));
        }
    }
}
