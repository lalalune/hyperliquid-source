//! Independent model for the fee validator's non-finite rejection step.
use std::collections::{btree_map, vec_deque};
type User = [u8; 20];

pub enum Rows<'a> {
    Small(vec_deque::Iter<'a, (User, f64)>),
    Large(btree_map::Iter<'a, User, f64>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a User, &'a f64);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(s) => s.next().map(|(k, v)| (k, v)),
            Self::Large(t) => t.next(),
        }
    }
}

// Keep a callable instantiation of the tree step in this compilation unit.
pub static TREE: fn(
    &mut btree_map::Iter<'static, User, f64>,
) -> Option<(&'static User, &'static f64)> = Iterator::next;

#[inline(never)]
pub fn invalid<'a>(
    rates: [&'a Vec<f64>; 4],
    ranges: [&'a Vec<f64>; 4],
    pair: &'a [f64; 2],
    extra: Rows<'a>,
) -> bool {
    let [fifth, sixth, ninth, eighth] = ranges;
    let prefix = rates
        .into_iter()
        .flatten()
        .chain(fifth)
        .chain(sixth)
        .chain(ninth)
        .chain(eighth)
        .chain(pair);
    let mut state = (Some(extra), Some(prefix));
    assert_eq!(std::mem::size_of_val(&state), 0xf0);
    scan(&mut state)
}

#[inline(never)]
fn scan<'a, I: Iterator<Item = &'a f64>>(rows: &mut (Option<Rows<'a>>, Option<I>)) -> bool {
    if let Some(it) = &mut rows.1 {
        if it.any(|x| !x.is_finite()) {
            return true;
        }
        rows.1 = None;
    }
    if let Some(it) = &mut rows.0 {
        return it.any(|(_, x)| !x.is_finite());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn each_input_and_ieee_boundary() {
        for (magnitude, reject) in [
            (0, false),
            (1, false),
            (0x7fefffffffffffff, false),
            (0x7ff0000000000000, true),
            (0x7ff0000000000001, true),
            (0x7ff8000000000000, true),
            (0x7fffffffffffffff, true),
        ] {
            for sign in [0, 1u64 << 63] {
                let x = f64::from_bits(sign | magnitude);
                for i in 0..12 {
                    let mut vals = [0.; 12];
                    vals[i] = x;
                    let v: [Vec<_>; 8] = std::array::from_fn(|j| vec![1., vals[j]]);
                    let rates = [&v[0], &v[1], &v[2], &v[3]];
                    let ranges = [&v[4], &v[5], &v[6], &v[7]];
                    let pair = [vals[8], vals[9]];
                    let rows = [([1; 20], vals[10]), ([2; 20], vals[11])];
                    let small = VecDeque::from(rows);
                    let large = BTreeMap::from(rows);
                    for extra in [Rows::Small(small.iter()), Rows::Large(large.iter())] {
                        assert_eq!(invalid(rates, ranges, &pair, extra), reject);
                    }
                }
            }
        }
    }

    #[test]
    fn resume_after_nonfinite_in_both_parts() {
        let mut ring = VecDeque::with_capacity(4);
        for i in 0..4 {
            ring.push_back(([i; 20], 0.));
        }
        ring.pop_front();
        ring.front_mut().unwrap().1 = f64::INFINITY;
        ring.push_back(([4; 20], f64::NAN));
        assert_eq!(ring.as_slices().1.len(), 1);
        let empty = vec![];
        let nonempty = vec![f64::NAN, 1., f64::NEG_INFINITY];
        let prefix = [&empty, &nonempty, &empty, &empty]
            .into_iter()
            .flatten()
            .chain(&empty)
            .chain(&empty)
            .chain(&empty)
            .chain(&empty)
            .chain(&[0., 0.]);
        let mut state = (Some(Rows::Small(ring.iter())), Some(prefix));
        for _ in 0..2 {
            assert!(scan(&mut state));
            assert!(state.1.is_some());
        }
        for _ in 0..2 {
            assert!(scan(&mut state));
            assert!(state.1.is_none());
        }
        assert!(!scan(&mut state));
        assert!(!scan(&mut state));
    }

    #[test]
    fn empty_and_multilevel_tree() {
        let v = vec![];
        let mut m = BTreeMap::new();
        for expected in [false, true] {
            assert_eq!(
                invalid([&v; 4], [&v; 4], &[0.; 2], Rows::Large(m.iter())),
                expected
            );
            for i in 0..=128 {
                m.insert([i; 20], if i == 128 { f64::INFINITY } else { 1. });
            }
        }
    }
}
