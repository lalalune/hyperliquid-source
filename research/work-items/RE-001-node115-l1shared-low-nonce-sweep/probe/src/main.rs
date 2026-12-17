use std::collections::VecDeque;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Rows = indexmap::IndexMap<[u8; 20], VecDeque<u64>>;
#[inline(never)]
pub fn sweep(rows: &mut Rows, floor: u64) {
    rows.retain(|_, q| {
        trim(q, floor);
        !q.is_empty()
    });
}

fn main() {
    black_box(sweep as fn(&mut Rows, u64));
    let mut rows = Rows::new();
    rows.insert([1; 20], VecDeque::from([9, 10]));
    sweep(black_box(&mut rows), 10);
    assert_eq!(rows[&[1; 20]], [10]);
}

fn trim(q: &mut VecDeque<u64>, floor: u64) {
    while q.front().map_or(false, |n| *n < floor) {
        q.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_across_holes() {
        let mut rows = Rows::new();
        for (key, values) in [
            (0, vec![5, 1]),
            (1, vec![]),
            (2, vec![2, 4, 5, 0]),
            (3, vec![4]),
            (4, vec![u64::MAX]),
        ] {
            rows.insert([key; 20], values.into());
        }
        sweep(&mut rows, 5);
        assert_eq!(
            rows.keys().copied().collect::<Vec<_>>(),
            [[0; 20], [2; 20], [4; 20]]
        );
        assert_eq!(rows[&[0; 20]], [5, 1]);
        assert_eq!(rows[&[2; 20]], [5, 0]);
        assert_eq!(rows[&[4; 20]], [u64::MAX]);
    }

    #[test]
    fn wraps_and_exhaustion() {
        let mut rows = Rows::new();
        sweep(&mut rows, 0);
        let mut wrapped = VecDeque::from([0, 1, 2, 3]);
        wrapped.pop_front();
        wrapped.pop_front();
        wrapped.extend([4, u64::MAX]);
        assert!(!wrapped.as_slices().1.is_empty());
        rows.insert([0; 20], wrapped);
        rows.insert([1; 20], VecDeque::with_capacity(2));
        sweep(&mut rows, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[&[0; 20]], [2, 3, 4, u64::MAX]);
        sweep(&mut rows, u64::MAX);
        assert_eq!(rows[&[0; 20]], [u64::MAX]);
        rows[&[0; 20]].clear();
        sweep(&mut rows, 0);
        assert!(rows.is_empty());
    }
}
