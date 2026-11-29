#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU16, CU32, CU64, CU8, DU128, DU32, DU64, DU8};
use std::cmp::Ordering;

#[inline(never)]
fn cmp_item<T>(a: &T, b: &T) -> Ordering {
    let pa = core::hint::black_box(a as *const T as usize);
    let pb = core::hint::black_box(b as *const T as usize);
    pa.cmp(&pb)
}

#[inline(never)]
fn cmp_ctx<T>(ctx: usize, a: &T, b: &T) -> Ordering {
    let pa = core::hint::black_box(a as *const T as usize ^ ctx);
    let pb = core::hint::black_box(b as *const T as usize ^ ctx);
    pa.cmp(&pb)
}

#[inline(never)]
fn sort_copy<T: Default + Copy + 'static>(n: usize) {
    let mut v: Vec<T> = vec![T::default(); n];
    v.sort_by(cmp_item);
    v.sort_unstable_by(cmp_item);
    let fp: fn(&T, &T) -> Ordering = core::hint::black_box(cmp_item::<T> as fn(&T, &T) -> Ordering);
    v.sort_by(fp);
    v.sort_unstable_by(fp);
    let ctx = core::hint::black_box(n);
    v.sort_by(|a, b| cmp_ctx(ctx, a, b));
    v.sort_unstable_by(|a, b| cmp_ctx(ctx, a, b));
    core::hint::black_box(v);
}

#[inline(never)]
fn sort_drop<T: Default + 'static>(n: usize) {
    let mut v: Vec<T> = (0..n).map(|_| T::default()).collect();
    v.sort_by(cmp_item);
    v.sort_unstable_by(cmp_item);
    let fp: fn(&T, &T) -> Ordering = core::hint::black_box(cmp_item::<T> as fn(&T, &T) -> Ordering);
    v.sort_by(fp);
    v.sort_unstable_by(fp);
    let ctx = core::hint::black_box(n);
    v.sort_by(|a, b| cmp_ctx(ctx, a, b));
    v.sort_unstable_by(|a, b| cmp_ctx(ctx, a, b));
    core::hint::black_box(v);
}

pub fn run_sort2(n: usize) {
    // Align-1 sizes
    sort_copy::<CU8<2>>(n);
    sort_copy::<CU8<3>>(n);
    sort_copy::<CU8<5>>(n);
    sort_copy::<CU8<6>>(n);
    sort_copy::<CU8<7>>(n);
    sort_copy::<CU8<9>>(n);
    sort_copy::<CU8<10>>(n);
    sort_copy::<CU8<12>>(n);
    sort_copy::<CU8<16>>(n);
    sort_copy::<CU8<24>>(n);
    sort_copy::<CU8<28>>(n);
    sort_copy::<CU8<36>>(n);
    sort_copy::<CU8<40>>(n);
    sort_copy::<CU8<48>>(n);
    sort_copy::<CU8<64>>(n);
    // Align-2 sizes
    sort_copy::<CU16<2>>(n);
    sort_copy::<CU16<3>>(n);
    sort_copy::<CU16<4>>(n);
    sort_copy::<CU16<5>>(n);
    sort_copy::<CU16<6>>(n);
    sort_copy::<CU16<8>>(n);
    sort_copy::<CU16<12>>(n);
    sort_copy::<CU16<16>>(n);
    // Align-4 sizes not in wave 1
    sort_copy::<CU32<2>>(n);
    sort_copy::<CU32<4>>(n);
    sort_copy::<CU32<6>>(n);
    sort_copy::<CU32<8>>(n);
    sort_copy::<CU32<9>>(n);
    sort_copy::<CU32<10>>(n);
    sort_copy::<CU32<11>>(n);
    sort_copy::<CU32<12>>(n);
    sort_copy::<CU32<14>>(n);
    sort_copy::<CU32<16>>(n);
    sort_copy::<CU32<18>>(n);
    sort_copy::<CU32<20>>(n);
    sort_copy::<CU32<24>>(n);
    // Align-8 sizes not in wave 1
    sort_copy::<CU64<11>>(n);
    sort_copy::<CU64<13>>(n);
    sort_copy::<CU64<15>>(n);
    sort_copy::<CU64<17>>(n);
    sort_copy::<CU64<18>>(n);
    sort_copy::<CU64<22>>(n);
    sort_copy::<CU64<24>>(n);
    sort_copy::<CU64<28>>(n);
    sort_copy::<CU64<32>>(n);
    // Align-16 sizes
    sort_copy::<CU128<2>>(n);
    sort_copy::<CU128<3>>(n);
    sort_copy::<CU128<4>>(n);
    sort_copy::<CU128<5>>(n);
    sort_copy::<CU128<6>>(n);
    sort_copy::<CU128<8>>(n);
    // Drop variants (align 1, 4, 8, 16)
    sort_drop::<DU8<20>>(n);
    sort_drop::<DU8<32>>(n);
    sort_drop::<DU32<2>>(n);
    sort_drop::<DU32<4>>(n);
    sort_drop::<DU32<6>>(n);
    sort_drop::<DU32<7>>(n);
    sort_drop::<DU32<8>>(n);
    sort_drop::<DU32<9>>(n);
    sort_drop::<DU32<10>>(n);
    sort_drop::<DU32<12>>(n);
    sort_drop::<DU64<9>>(n);
    sort_drop::<DU64<11>>(n);
    sort_drop::<DU64<13>>(n);
    sort_drop::<DU64<14>>(n);
    sort_drop::<DU64<15>>(n);
    sort_drop::<DU64<18>>(n);
    sort_drop::<DU64<20>>(n);
    sort_drop::<DU64<24>>(n);
    sort_drop::<DU128<1>>(n);
    sort_drop::<DU128<2>>(n);
    sort_drop::<DU128<3>>(n);
    sort_drop::<DU128<4>>(n);
}
