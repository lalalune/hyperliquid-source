#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CopyU32, CopyU64, CopyU8, DropU32, DropU64};
use std::collections::VecDeque;

#[inline(never)]
pub fn ex_vd<T: Default + 'static>(n: usize) {
    let mut d: VecDeque<T> = VecDeque::new();
    for _ in 0..n {
        d.push_back(T::default());
        d.push_front(T::default());
    }
    let _ = core::hint::black_box(d.pop_front());
    let _ = core::hint::black_box(d.pop_back());
    d.reserve(n);
    d.truncate(1);
    d.clear();
    core::hint::black_box(d);
}

pub fn run_vd(n: usize) {
    ex_vd::<u8>(n);
    ex_vd::<u16>(n);
    ex_vd::<u32>(n);
    ex_vd::<u64>(n);
    ex_vd::<u128>(n);
    ex_vd::<CopyU8<20>>(n);
    ex_vd::<CopyU8<32>>(n);
    ex_vd::<CopyU32<3>>(n);
    ex_vd::<CopyU32<5>>(n);
    ex_vd::<CopyU32<7>>(n);
    ex_vd::<CopyU64<2>>(n);
    ex_vd::<CopyU64<3>>(n);
    ex_vd::<CopyU64<4>>(n);
    ex_vd::<CopyU64<5>>(n);
    ex_vd::<CopyU64<6>>(n);
    ex_vd::<CopyU64<7>>(n);
    ex_vd::<CopyU64<8>>(n);
    ex_vd::<CopyU64<9>>(n);
    ex_vd::<CopyU64<10>>(n);
    ex_vd::<CopyU64<12>>(n);
    ex_vd::<CopyU64<14>>(n);
    ex_vd::<CopyU64<16>>(n);
    ex_vd::<CopyU64<20>>(n);
    ex_vd::<CopyU64<24>>(n);
    ex_vd::<CopyU64<32>>(n);
    ex_vd::<DropU32<3>>(n);
    ex_vd::<DropU32<5>>(n);
    ex_vd::<DropU64<1>>(n);
    ex_vd::<DropU64<2>>(n);
    ex_vd::<DropU64<3>>(n);
    ex_vd::<DropU64<4>>(n);
    ex_vd::<DropU64<5>>(n);
    ex_vd::<DropU64<6>>(n);
    ex_vd::<DropU64<7>>(n);
    ex_vd::<DropU64<8>>(n);
    ex_vd::<DropU64<10>>(n);
    ex_vd::<DropU64<12>>(n);
    ex_vd::<DropU64<16>>(n);
    ex_vd::<DropU64<20>>(n);
    ex_vd::<String>(n);
    ex_vd::<Vec<u8>>(n);
}
