//! RE-004 #3908. Collect (pair index, book reference) by either token.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
#[derive(Debug)]
pub struct Book {
    pub prefix: [u64; 34],
    pub pair: usize,
    pub tail: u64,
}

type Pairs = Vec<[u64; 4]>;

#[inline(never)]
fn select<I: Iterator>(mut matching: I) -> Vec<I::Item> {
    let Some(first) = matching.next() else {
        return Vec::new();
    };
    let mut initial = Vec::with_capacity(4);
    initial.push(first);
    let mut out = initial;
    out.extend(matching);
    out
}

// Keep the collector addressable so its return ABI survives ThinLTO.
fn apply<I: Iterator>(it: I) -> Vec<I::Item> {
    black_box(select::<I> as fn(I) -> Vec<I::Item>)(it)
}

pub fn books<'a>(pairs: &Pairs, items: &'a [Book], key: &u64) -> Vec<(usize, &'a Book)> {
    apply(
        items
            .iter()
            .filter(move |it| [spot_meta::pair(pairs, it.pair)[0], spot_meta::pair(pairs, it.pair)[1]].contains(key))
            .map(|it| (it.pair, it)),
    )
}

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

fn main() {
    black_box(books as *const ());
    black_box(Vec::<[usize; 4]>::reserve as fn(&mut Vec<[usize; 4]>, usize));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn book(pair: usize) -> Book {
        Book {
            prefix: [0; 34],
            pair,
            tail: 0,
        }
    }

    #[test]
    fn both_tokens_duplicates_and_order() {
        assert_eq!(std::mem::size_of::<Book>(), 288);
        assert_eq!(std::mem::offset_of!(Book, pair), 272);
        let pairs = vec![[9, 0, 0, 0], [0, 9, 0, 0], [0, 0, 9, 9], [9, 9, 0, 0]];
        let rows = [1, 3, 0, 2, 1].map(book);
        let hits = books(&pairs, &rows, &9);
        assert_eq!(hits.capacity(), 4);
        assert_eq!(hits.len(), 4);
        for ((id, hit), pos) in hits.into_iter().zip([0, 1, 2, 4]) {
            assert_eq!(id, rows[pos].pair);
            assert!(std::ptr::eq(hit, &rows[pos]));
        }
    }

    #[test]
    fn empty_missed_and_growing() {
        let pairs = vec![[0, u64::MAX, 0, 0]];
        let rows = (0..19).map(|_| book(0)).collect::<Vec<_>>();
        for v in [books(&pairs, &[], &0), books(&pairs, &rows, &1)] {
            assert_eq!((v.len(), v.capacity()), (0, 0));
        }
        let hits = books(&pairs, &rows, &u64::MAX);
        assert_eq!(hits.len(), rows.len());
        for ((_, hit), row) in hits.into_iter().zip(&rows) {
            assert!(std::ptr::eq(hit, row));
        }
    }

    #[test]
    fn bounds_before_and_after_first_hit() {
        let pairs = vec![[1, 2, 0, 0]];
        for key in [0, 2] {
            assert!(
                std::panic::catch_unwind(|| books(&pairs, &[book(0), book(1)], &key).len())
                    .is_err()
            );
        }
    }
}
