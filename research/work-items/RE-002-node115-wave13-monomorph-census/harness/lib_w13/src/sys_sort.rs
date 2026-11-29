#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::{CU128, CU16, CU32, CU64, CU8, DU128, DU64};
use std::cmp::Ordering;

#[inline(never)]
fn cmp_fn<T: Ord>(a: &T, b: &T) -> Ordering {
    core::hint::black_box(a.cmp(b))
}

#[inline(never)]
fn ex_sort<T: Ord + Default + 'static>(n: usize) {
    let mut v1: Vec<T> = (0..n.min(64)).map(|_| T::default()).collect();
    v1.sort();
    core::hint::black_box(&mut v1);

    let f: fn(&T, &T) -> Ordering = core::hint::black_box(cmp_fn::<T>);
    v1.sort_by(f);
    core::hint::black_box(&mut v1);

    let bias = core::hint::black_box(n);
    v1.sort_by(|a, b| {
        if bias == 0 { b.cmp(a) } else { a.cmp(b) }
    });
    core::hint::black_box(&mut v1);

    v1.sort_unstable_by(f);
    core::hint::black_box(&mut v1);
}

pub fn run_sort(n: usize) {
    ex_sort::<u8>(n);
    ex_sort::<u16>(n);
    ex_sort::<u32>(n);
    ex_sort::<u64>(n);
    ex_sort::<u128>(n);
    ex_sort::<CU8<3>>(n);
    ex_sort::<CU8<5>>(n);
    ex_sort::<CU8<6>>(n);
    ex_sort::<CU8<7>>(n);
    ex_sort::<CU8<12>>(n);
    ex_sort::<CU8<20>>(n);
    ex_sort::<CU8<24>>(n);
    ex_sort::<CU8<32>>(n);
    ex_sort::<CU8<40>>(n);
    ex_sort::<CU8<48>>(n);
    ex_sort::<CU8<64>>(n);
    ex_sort::<CU16<3>>(n);
    ex_sort::<CU16<5>>(n);
    ex_sort::<CU16<6>>(n);
    ex_sort::<CU32<2>>(n);
    ex_sort::<CU32<3>>(n);
    ex_sort::<CU32<4>>(n);
    ex_sort::<CU32<5>>(n);
    ex_sort::<CU32<6>>(n);
    ex_sort::<CU32<7>>(n);
    ex_sort::<CU32<8>>(n);
    ex_sort::<CU32<9>>(n);
    ex_sort::<CU32<10>>(n);
    ex_sort::<CU32<12>>(n);
    ex_sort::<CU32<16>>(n);
    ex_sort::<CU64<2>>(n);
    ex_sort::<CU64<3>>(n);
    ex_sort::<CU64<4>>(n);
    ex_sort::<CU64<5>>(n);
    ex_sort::<CU64<6>>(n);
    ex_sort::<CU64<7>>(n);
    ex_sort::<CU64<8>>(n);
    ex_sort::<CU64<9>>(n);
    ex_sort::<CU64<10>>(n);
    ex_sort::<CU64<11>>(n);
    ex_sort::<CU64<12>>(n);
    ex_sort::<CU64<14>>(n);
    ex_sort::<CU64<16>>(n);
    ex_sort::<CU64<18>>(n);
    ex_sort::<CU64<20>>(n);
    ex_sort::<CU64<24>>(n);
    ex_sort::<CU64<28>>(n);
    ex_sort::<CU64<32>>(n);
    ex_sort::<CU128<2>>(n);
    ex_sort::<CU128<3>>(n);
    ex_sort::<CU128<4>>(n);
    ex_sort::<CU128<5>>(n);
    ex_sort::<CU128<6>>(n);
    ex_sort::<CU128<8>>(n);
    ex_sort::<DU64<1>>(n);
    ex_sort::<DU64<2>>(n);
    ex_sort::<DU64<3>>(n);
    ex_sort::<DU64<4>>(n);
    ex_sort::<DU64<5>>(n);
    ex_sort::<DU64<6>>(n);
    ex_sort::<DU64<7>>(n);
    ex_sort::<DU64<8>>(n);
    ex_sort::<DU64<9>>(n);
    ex_sort::<DU64<10>>(n);
    ex_sort::<DU64<12>>(n);
    ex_sort::<DU64<14>>(n);
    ex_sort::<DU64<16>>(n);
    ex_sort::<DU64<20>>(n);
    ex_sort::<DU64<24>>(n);
    ex_sort::<DU128<1>>(n);
    ex_sort::<DU128<2>>(n);
    ex_sort::<DU128<3>>(n);
    ex_sort::<DU128<4>>(n);
    ex_sort::<String>(n);
    ex_sort::<Vec<u8>>(n);
    ex_sort::<(u64, String)>(n);
    ex_sort::<(u64, Vec<u8>)>(n);
    ex_sort::<(String, u64)>(n);
    ex_sort::<(String, String)>(n);
}
