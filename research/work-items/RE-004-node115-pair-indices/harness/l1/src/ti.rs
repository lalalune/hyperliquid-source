//! RE-004 #3908. Spot pair indices for a borrowed second-token key.
use std::hint::black_box;

#[repr(C)]
pub struct Spot {
    pub pairs: Vec<[usize; 4]>,
}

#[repr(C)]
pub struct Selection<'a> {
    pub meta: &'a Spot,
    pub key: &'a usize,
    pub start: usize,
    pub end: usize,
}

#[inline(never)]
#[allow(unsafe_code)]
#[no_mangle]
pub fn pair_indices(filter: Selection<'_>) -> Vec<usize> {
    let end = filter.end;
    let mut matching =
        (filter.start..end).filter(|&index| filter.meta.pairs[index][1] == *filter.key);
    let Some(first) = matching.next() else {
        return Vec::new();
    };
    let mut initial = Vec::with_capacity(4);
    initial.push(first);
    let mut indices = initial;
    indices.extend(matching);
    indices
}

pub fn anchor() {
    black_box(pair_indices as fn(Selection) -> Vec<usize>);
    black_box(Vec::<[usize; 4]>::reserve as fn(&mut Vec<[usize; 4]>, usize));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(meta: &Spot, key: usize, start: usize, end: usize) -> Vec<usize> {
        pair_indices(Selection {
            meta,
            key: &key,
            start,
            end,
        })
    }

    #[test]
    fn compare_second_word_only_and_keep_input_indices() {
        let m = Spot {
            pairs: vec![[7, 2, 7, 7], [4, 7, 0, 0], [7, 7, 7, 7], [0, 7, 0, 0]],
        };
        assert_eq!(query(&m, 7, 0, 3), [1, 2]);
        assert_eq!(query(&m, 7, 2, 4), [2, 3]);
        for (lo, hi) in [(4, 4), (8, 4), (0, 1)] {
            assert_eq!(query(&m, 7, lo, hi).capacity(), 0);
        }
    }

    #[test]
    fn capacity_and_growth() {
        let m = Spot {
            pairs: vec![[0, usize::MAX, 0, 0]; 19],
        };
        for n in 1..=19 {
            let indices = query(&m, usize::MAX, 0, n);
            assert!(indices.iter().copied().eq(0..n));
            if n <= 4 {
                assert_eq!(indices.capacity(), 4);
            }
        }
    }

    #[test]
    fn bounds_before_and_after_allocation() {
        let m = Spot {
            pairs: vec![[0; 4]; 5],
        };
        for key in [0, 1] {
            assert!(std::panic::catch_unwind(|| query(&m, key, 0, 6)).is_err());
        }
    }
}
