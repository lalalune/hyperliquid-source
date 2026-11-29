#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CopyU32, CopyU64, CopyU8, DropU32, DropU64};
use std::cmp::Ordering;

#[inline(never)]
fn opaque_cmp<T>(a: &T, b: &T) -> Ordering {
    let pa = core::hint::black_box(a as *const T as usize);
    let pb = core::hint::black_box(b as *const T as usize);
    pa.cmp(&pb)
}

#[inline(never)]
fn opaque_cmp_ctx<T>(ctx: usize, a: &T, b: &T) -> Ordering {
    let pa = core::hint::black_box(a as *const T as usize ^ ctx);
    let pb = core::hint::black_box(b as *const T as usize ^ ctx);
    pa.cmp(&pb)
}

#[inline(never)]
pub fn ex_sort_copy<T: Default + Copy + 'static>(n: usize) {
    let mut v: Vec<T> = vec![T::default(); n];
    // 1. ZST fn item comparator
    v.sort_by(opaque_cmp);
    v.sort_unstable_by(opaque_cmp);
    // 2. Non-ZST fn pointer comparator (passes %r9!)
    let fp: fn(&T, &T) -> Ordering = core::hint::black_box(opaque_cmp::<T> as fn(&T, &T) -> Ordering);
    v.sort_by(fp);
    v.sort_unstable_by(fp);
    // 3. Capturing closure comparator (passes %r9 = &mut env!)
    let ctx = core::hint::black_box(n);
    v.sort_by(|a, b| opaque_cmp_ctx(ctx, a, b));
    v.sort_unstable_by(|a, b| opaque_cmp_ctx(ctx, a, b));
    core::hint::black_box(v);
}

#[inline(never)]
pub fn ex_sort_drop<T: Default + 'static>(n: usize) {
    let mut v: Vec<T> = (0..n).map(|_| T::default()).collect();
    v.sort_by(opaque_cmp);
    v.sort_unstable_by(opaque_cmp);
    let fp: fn(&T, &T) -> Ordering = core::hint::black_box(opaque_cmp::<T> as fn(&T, &T) -> Ordering);
    v.sort_by(fp);
    v.sort_unstable_by(fp);
    let ctx = core::hint::black_box(n);
    v.sort_by(|a, b| opaque_cmp_ctx(ctx, a, b));
    v.sort_unstable_by(|a, b| opaque_cmp_ctx(ctx, a, b));
    core::hint::black_box(v);
}

#[inline(never)]
pub fn ex_sort_ord<T: Default + Ord + Clone + 'static>(n: usize) {
    let mut v: Vec<T> = vec![T::default(); n];
    v.sort();
    v.sort_unstable();
    core::hint::black_box(v);
}

pub fn run_sort(n: usize) {
    ex_sort_ord::<u32>(n);
    ex_sort_ord::<u64>(n);
    ex_sort_ord::<u128>(n);
    ex_sort_ord::<i64>(n);
    ex_sort_ord::<String>(n);
    ex_sort_ord::<(u64, u64)>(n);
    ex_sort_ord::<(u32, u64)>(n);
    ex_sort_ord::<([u8; 20], u64)>(n);
    ex_sort_copy::<u8>(n);
    ex_sort_copy::<u16>(n);
    ex_sort_copy::<u32>(n);
    ex_sort_copy::<u64>(n);
    ex_sort_copy::<u128>(n);
    ex_sort_copy::<CopyU8<20>>(n);
    ex_sort_copy::<CopyU8<32>>(n);
    ex_sort_copy::<CopyU32<3>>(n);
    ex_sort_copy::<CopyU32<5>>(n);
    ex_sort_copy::<CopyU32<7>>(n);
    ex_sort_copy::<CopyU64<2>>(n);
    ex_sort_copy::<CopyU64<3>>(n);
    ex_sort_copy::<CopyU64<4>>(n);
    ex_sort_copy::<CopyU64<5>>(n);
    ex_sort_copy::<CopyU64<6>>(n);
    ex_sort_copy::<CopyU64<7>>(n);
    ex_sort_copy::<CopyU64<8>>(n);
    ex_sort_copy::<CopyU64<9>>(n);
    ex_sort_copy::<CopyU64<10>>(n);
    ex_sort_copy::<CopyU64<12>>(n);
    ex_sort_copy::<CopyU64<14>>(n);
    ex_sort_copy::<CopyU64<16>>(n);
    ex_sort_copy::<CopyU64<20>>(n);
    ex_sort_drop::<DropU32<3>>(n);
    ex_sort_drop::<DropU32<5>>(n);
    ex_sort_drop::<DropU64<1>>(n);
    ex_sort_drop::<DropU64<2>>(n);
    ex_sort_drop::<DropU64<3>>(n);
    ex_sort_drop::<DropU64<4>>(n);
    ex_sort_drop::<DropU64<5>>(n);
    ex_sort_drop::<DropU64<6>>(n);
    ex_sort_drop::<DropU64<7>>(n);
    ex_sort_drop::<DropU64<8>>(n);
    ex_sort_drop::<DropU64<10>>(n);
    ex_sort_drop::<DropU64<12>>(n);
    ex_sort_drop::<DropU64<16>>(n);
    ex_sort_drop::<String>(n);
    ex_sort_drop::<Vec<u8>>(n);
}
