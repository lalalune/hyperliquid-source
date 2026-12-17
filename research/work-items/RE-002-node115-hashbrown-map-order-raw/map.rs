//! Compile-only order probes for 64-byte and 32-byte map entries.
#![forbid(unsafe_code)]

use std::{cmp::Ordering, net::IpAddr};
use std::arch::x86_64::_subborrow_u64;

type Wide = [u64; 4];
type Slots = (Wide, Wide);

#[inline(always)]
fn compare(a: &Wide, b: &Wide) -> Ordering {
    let mut difference = 0;
    let mut digit = 0;
    let mut borrow = 0;
    for i in 0..4 {
        borrow = _subborrow_u64(borrow, a[i], b[i], &mut digit);
        difference |= digit;
    }
    if difference == 0 {
        Ordering::Equal
    } else if borrow != 0 {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

pub fn limbs(records: &mut [Slots]) {
    records.sort_by(|a, b| compare(&a.0, &b.0));
}

pub fn arrays(records: &mut [Slots]) {
    records.sort_by(|a, b| a.0.cmp(&b.0));
}

pub fn endpoint(records: &mut [((IpAddr, u16), u64)]) {
    records.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(always)]
fn cmp(a: Wide, b: Wide) -> Ordering {
    let (low, borrow) = a[0].overflowing_sub(b[0]);
    let (mid, borrow) = a[1].borrowing_sub(b[1], borrow);
    let (high, borrow) = a[2].borrowing_sub(b[2], borrow);
    let (top, borrow) = a[3].borrowing_sub(b[3], borrow);
    if low | mid | high | top == 0 {
        Ordering::Equal
    } else if borrow {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

pub fn portable(records: &mut [Slots]) {
    records.sort_by(|a, b| cmp(a.0, b.0));
}
