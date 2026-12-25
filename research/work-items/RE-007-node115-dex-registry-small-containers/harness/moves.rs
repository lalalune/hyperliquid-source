//! Drop of an owning iterator over 88-byte records (#115 0x2824070, 0x59d1a70) and an in-place
//! `into_iter().take(n).collect()` over 168-byte rows (#115 0x231d880).
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
pub mod record;
use record::{Action, Lists};
use std::hint::black_box;

pub struct Row {
    pub head: Lists,
    pub tail: [u64; 10],
}

#[inline(never)]
pub fn first(rows: Vec<Row>, n: usize) -> Vec<Row> {
    rows.into_iter().take(n).collect()
}
#[inline(never)]
pub fn collect(rows: std::iter::Take<std::vec::IntoIter<Row>>) -> Vec<Row> {
    rows.collect()
}
#[inline(never)]
pub fn lists(x: Lists) {
    black_box(1u8);
    drop(x)
}
#[inline(never)]
pub fn pair(x: (Lists, u8)) {
    black_box(2u8);
    drop(x)
}
#[inline(never)]
pub fn list(x: Vec<Action>) {
    black_box(3u8);
    drop(x)
}
#[inline(never)]
pub fn tagged(x: (Vec<Action>, u8)) {
    black_box(3u8);
    drop(x)
}

#[unsafe(no_mangle)]
pub fn users() {
    black_box((lists as fn(_), pair as fn(_), list as fn(_), tagged as fn(_)));
    black_box((
        std::ptr::drop_in_place::<std::vec::IntoIter<Action>> as unsafe fn(_),
        std::ptr::drop_in_place::<Vec<Action>> as unsafe fn(_),
    ));
    black_box((first as fn(_, _) -> _, collect as fn(_) -> _));
}

#[cfg(test)]
mod tests {
    use super::record::*;
    use super::*;

    #[test]
    fn iterator_drop_skips_taken_rows() {
        let mut rows = vec![Action::Lists(sample(1)), Action::Note(Note::Empty), Action::Lists(sample(5))].into_iter();
        let taken = rows.next();
        drop(rows);
        assert_eq!(DROPPED.take(), [5, 6]);
        drop(taken);
        assert_eq!(DROPPED.take(), [1, 2]);
    }

    #[test]
    fn take_keeps_the_allocation_and_drops_the_tail() {
        assert_eq!(size_of::<Row>(), 168);
        for n in 0..5 {
            let rows: Vec<_> = (0..3).map(|i| Row { head: sample(10 * i), tail: [i; 10] }).collect();
            let (at, cap) = (rows.as_ptr(), rows.capacity());
            let kept = first(rows, n);
            assert_eq!((kept.as_ptr(), kept.capacity(), kept.len()), (at, cap, n.min(3)));
            assert!(kept.iter().enumerate().all(|(i, r)| r.tail == [i as u64; 10]));
            let want: Vec<u64> = (n.min(3) as u64..3).flat_map(|i| [10 * i, 10 * i + 1]).collect();
            assert_eq!(DROPPED.take(), want);
            drop(kept);
            DROPPED.take();
        }
    }
}
