#![forbid(unsafe_code)]
//! Clean-room reconstruction of the two Node #115 `foundation` (#3906)
//! `VecDeque<Elem32>::binary_search_by` monomorphizations at
//! `0x24c8c30..0x24c8edc` (684 B) and `0x57f57e0..0x57f5a8c` (684 B).
//!
//! Layout and ordering semantics grounded in Node #115:
//! - 32-byte element (`shl $5`) whose leading byte is a 2-variant enum
//!   wrapped in a derived-`Ord` optional-like enum (`None` niche tag `2`,
//!   `Some(A)` = `0`, `Some(B)` = `1`).
//! - Descending binary search `d.binary_search_by(|e| target.cmp(&e.key))`
//!   over the ring-buffer `VecDeque` (`front` and `back` slices).

use std::collections::VecDeque;
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DerivedOptSide {
    None,
    Some(Side),
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elem32 {
    pub key: DerivedOptSide,
    pub payload: [u8; 31],
}

#[inline(never)]
pub fn search_descending(d: &VecDeque<Elem32>, target: &DerivedOptSide) -> Result<usize, usize> {
    d.binary_search_by(|e| target.cmp(&e.key))
}

#[inline(never)]
pub fn search_descending_ok(d: &VecDeque<Elem32>, target: &DerivedOptSide) -> Option<usize> {
    d.binary_search_by(|e| target.cmp(&e.key)).ok()
}

/// Source negative control: ascending order `e.key.cmp(target)` instead of
/// Node #115's descending `target.cmp(&e.key)`.
#[inline(never)]
pub fn ctl_wrong_order(d: &VecDeque<Elem32>, target: &DerivedOptSide) -> Result<usize, usize> {
    d.binary_search_by(|e| e.key.cmp(target))
}

fn main() {
    let d: VecDeque<Elem32> = black_box(VecDeque::new());
    let k = black_box(DerivedOptSide::None);
    let _ = black_box(search_descending(&d, &k));
    let _ = black_box(search_descending_ok(&d, &k));
    let _ = black_box(ctl_wrong_order(&d, &k));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elem(key: DerivedOptSide, tag: u8) -> Elem32 {
        Elem32 {
            key,
            payload: [tag; 31],
        }
    }

    #[test]
    fn empty_deque_returns_err_zero() {
        let d: VecDeque<Elem32> = VecDeque::new();
        assert_eq!(search_descending(&d, &DerivedOptSide::None), Err(0));
        assert_eq!(
            search_descending(&d, &DerivedOptSide::Some(Side::Bid)),
            Err(0)
        );
        assert_eq!(
            search_descending(&d, &DerivedOptSide::Some(Side::Ask)),
            Err(0)
        );
    }

    #[test]
    fn contiguous_and_wrapped_ring_buffer_descending_order() {
        // Descending under DerivedOptSide::Ord: Some(Ask) > Some(Bid) > None.
        let mut d: VecDeque<Elem32> = VecDeque::with_capacity(8);
        // Push/pop to force head > 0 so as_slices() splits into non-empty front & back.
        for i in 0..5u8 {
            d.push_back(elem(DerivedOptSide::None, i));
        }
        for _ in 0..5 {
            d.pop_front();
        }
        d.push_back(elem(DerivedOptSide::Some(Side::Ask), 1));
        d.push_back(elem(DerivedOptSide::Some(Side::Ask), 2));
        d.push_back(elem(DerivedOptSide::Some(Side::Bid), 3));
        d.push_back(elem(DerivedOptSide::Some(Side::Bid), 4));
        d.push_back(elem(DerivedOptSide::None, 5));
        d.push_back(elem(DerivedOptSide::None, 6));

        let (front, back) = d.as_slices();
        assert!(!front.is_empty() && !back.is_empty(), "must wrap ring buffer");

        let idx_ask = search_descending(&d, &DerivedOptSide::Some(Side::Ask)).unwrap();
        assert_eq!(d[idx_ask].key, DerivedOptSide::Some(Side::Ask));
        let idx_bid = search_descending(&d, &DerivedOptSide::Some(Side::Bid)).unwrap();
        assert_eq!(d[idx_bid].key, DerivedOptSide::Some(Side::Bid));
        let idx_none = search_descending(&d, &DerivedOptSide::None).unwrap();
        assert_eq!(d[idx_none].key, DerivedOptSide::None);
    }

    #[test]
    fn miss_insertion_indices_for_missing_middle_and_extremes() {
        // Only Ask and None present (missing Bid -> Err(1))
        let mut d: VecDeque<Elem32> = VecDeque::with_capacity(4);
        d.push_back(elem(DerivedOptSide::None, 0));
        d.pop_front();
        d.push_back(elem(DerivedOptSide::Some(Side::Ask), 1));
        d.push_back(elem(DerivedOptSide::None, 2));

        assert_eq!(search_descending(&d, &DerivedOptSide::Some(Side::Ask)), Ok(0));
        assert_eq!(
            search_descending(&d, &DerivedOptSide::Some(Side::Bid)),
            Err(1)
        );
        assert_eq!(search_descending(&d, &DerivedOptSide::None), Ok(1));

        // Only Bid present -> Ask inserts at 0, None inserts at 1
        let mut single: VecDeque<Elem32> = VecDeque::new();
        single.push_back(elem(DerivedOptSide::Some(Side::Bid), 7));
        assert_eq!(
            search_descending(&single, &DerivedOptSide::Some(Side::Ask)),
            Err(0)
        );
        assert_eq!(
            search_descending(&single, &DerivedOptSide::Some(Side::Bid)),
            Ok(0)
        );
        assert_eq!(search_descending(&single, &DerivedOptSide::None), Err(1));
    }

    #[test]
    fn negative_control_ascending_order_disagrees_on_descending_deque() {
        let mut d: VecDeque<Elem32> = VecDeque::new();
        d.push_back(elem(DerivedOptSide::Some(Side::Ask), 1));
        d.push_back(elem(DerivedOptSide::None, 2));
        // Descending search finds Ask at 0; ascending control misses Ask.
        assert_eq!(search_descending(&d, &DerivedOptSide::Some(Side::Ask)), Ok(0));
        assert!(ctl_wrong_order(&d, &DerivedOptSide::Some(Side::Ask)).is_err());
    }
}
