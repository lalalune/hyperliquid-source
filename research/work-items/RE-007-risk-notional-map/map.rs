use std::collections::{BTreeMap, VecDeque};
type Value = [u64; 3];
type Entry = (u64, Value);
pub enum Map {
    Small(VecDeque<Entry>),
    Large(BTreeMap<u64, Value>),
}
#[inline(never)]
fn pack(mut rows: Vec<Entry>) -> Map {
    order::order(&mut rows);
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(&mut a.1, &mut b.1);
            true
        } else {
            false
        }
    });
    finish(rows)
}
#[inline(always)]
fn finish(rows: Vec<Entry>) -> Map {
    if rows.len() > 64 {
        Map::Large(rows.into_iter().collect())
    } else {
        let mut small = VecDeque::from(rows);
        small.shrink_to_fit();
        Map::Small(small)
    }
}
fn main() {
    std::hint::black_box(pack(std::hint::black_box(Vec::new())));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(keys: &[u64]) {
        let mut rows = Vec::with_capacity(keys.len() + 17);
        for (i, &k) in keys.iter().enumerate() {
            rows.push((k, [i as u64, !k, k ^ i as u64]));
        }
        // Select each key's last occurrence without sorting the input.
        let mut distinct = keys.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let expected: Vec<Entry> = distinct
            .iter()
            .map(|&k| *rows.iter().rev().find(|row| row.0 == k).unwrap())
            .collect();
        let actual: Vec<_> = match pack(rows) {
            Map::Small(q) => {
                assert!(expected.len() <= 64);
                assert_eq!(q.capacity(), q.len());
                q.into()
            }
            Map::Large(t) => {
                assert!(expected.len() > 64);
                t.into_iter().collect()
            }
        };
        assert_eq!(actual, expected);
    }
    #[test]
    fn insertion_and_drift() {
        for n in [0, 1, 2, 19, 20, 21, 22, 64, 65, 129, 513] {
            check(&vec![u64::MAX; n]);
            let keys: Vec<_> = [1 << 63, 0, u64::MAX, 1, 1 << 63, 7]
                .into_iter()
                .cycle()
                .take(n)
                .collect();
            check(&keys);
        }
    }
    #[test]
    fn retained_count() {
        for n in [63, 64, 65, 66] {
            let keys: Vec<_> = (0..n).rev().collect();
            check(&keys);
            check(&[keys.clone(), vec![0, 1, n - 1]].concat());
            check(
                &keys
                    .iter()
                    .copied()
                    .cycle()
                    .take(8 * n as usize)
                    .collect::<Vec<_>>(),
            );
        }
    }
}
