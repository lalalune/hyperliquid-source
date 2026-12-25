// MIT. In-place projection of owned rows.
#[cfg(not(test))]
mod jem;

type Key = [u8; 20];
#[repr(C)]
#[cfg_attr(not(owned), derive(Clone, Copy))]
pub struct Row<T>(Key, T, [u64; 2]);

#[unsafe(no_mangle)]
pub fn words(rows: std::vec::IntoIter<Row<u64>>) -> Vec<(Key, u64)> {
    rows.map(|Row(key, value, _)| (key, value)).collect()
}

#[unsafe(no_mangle)]
pub fn reals(rows: std::vec::IntoIter<Row<f64>>) -> Vec<(Key, f64)> {
    rows.map(|Row(key, value, _)| (key, value)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strides() {
        assert_eq!(size_of::<Row<u64>>(), 48);
        assert_eq!(size_of::<Row<f64>>(), 48);
        assert_eq!(std::mem::offset_of!(Row<u64>, 1), 24);
        assert_eq!(std::mem::offset_of!(Row<f64>, 1), 24);
        assert_eq!(size_of::<(Key, u64)>(), 32);
        assert_eq!(size_of::<(Key, f64)>(), 32);
    }

    #[test]
    fn partial_iterators() {
        for n in 0..=13 {
            for consumed in 0..=n {
                let mut src = Vec::with_capacity(n);
                src.extend((0..n).map(|i| Row([i as u8; 20], u64::MAX - i as u64, [9, 13])));
                let capacity = src.capacity();
                let mut iter = src.into_iter();
                for _ in 0..consumed {
                    iter.next();
                }
                let result = words(iter);
                assert_eq!(result.capacity(), capacity * 48 / 32);
                assert_eq!(
                    result,
                    (consumed..n)
                        .map(|i| ([i as u8; 20], u64::MAX - i as u64))
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn bits() {
        let bits = [
            0,
            1,
            1 << 63,
            u64::MAX,
            0x7ff8000000001234,
            0x7ff0000000000000,
        ];
        let src: Vec<_> = bits
            .iter()
            .map(|b| Row([1; 20], f64::from_bits(*b), [7, 8]))
            .collect();
        let result = reals(src.into_iter());
        assert_eq!(
            result.iter().map(|(_, v)| v.to_bits()).collect::<Vec<_>>(),
            bits
        );
    }
}

use std::collections::BTreeSet;
type Pair = (Key, u64);

#[unsafe(no_mangle)]
pub fn members(rows: &[Pair], set: &BTreeSet<Key>) -> Vec<u64> {
    rows.iter()
        .filter(move |(key, _)| set.contains(key))
        .map(|(_, value)| *value)
        .collect()
}

#[unsafe(no_mangle)]
pub fn fused(rows: &[Pair], set: &BTreeSet<Key>) -> Vec<u64> {
    rows.iter()
        .filter_map(move |(key, value)| set.contains(key).then_some(*value))
        .collect()
}

#[test]
fn membership() {
    let keys: BTreeSet<_> = (0..128).map(|i| [2 * i; 20]).collect();
    for n in [0, 1, 3, 4, 5, 12, 128, 256] {
        let mut rows: Vec<_> = (0..n).rev().map(|i| ([i as u8; 20], i as u64)).collect();
        let mut expected: Vec<_> = (0..n)
            .rev()
            .filter(|i| i % 2 == 0)
            .map(|i| i as u64)
            .collect();
        assert_eq!(members(&rows, &keys), expected);
        rows.extend([([0; 20], 17), ([0; 20], 18)]);
        expected.extend([17, 18]);
        assert_eq!(members(&rows, &keys), expected);
        assert_eq!(fused(&rows, &keys), expected);
        assert!(members(&rows, &BTreeSet::new()).is_empty());
    }
}
