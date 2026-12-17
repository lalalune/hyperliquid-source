#![allow(dead_code)]
#[path = "../../common/sorts.rs"]
pub mod sorts;

/// Enlarges the `core::slice::sort::shared::pivot` codegen unit.
#[inline(never)]
pub fn ballast<T: Ord>(v: &mut Vec<T>) {
    v.sort_unstable();
}

pub fn run() {
    sorts::run();
    std::hint::black_box(ballast::<u8> as fn(&mut Vec<u8>));
    std::hint::black_box(ballast::<u16> as fn(&mut Vec<u16>));
    std::hint::black_box(ballast::<u32> as fn(&mut Vec<u32>));
    std::hint::black_box(ballast::<u64> as fn(&mut Vec<u64>));
    std::hint::black_box(ballast::<i8> as fn(&mut Vec<i8>));
    std::hint::black_box(ballast::<i16> as fn(&mut Vec<i16>));
    std::hint::black_box(ballast::<i32> as fn(&mut Vec<i32>));
    std::hint::black_box(ballast::<i64> as fn(&mut Vec<i64>));
    std::hint::black_box(ballast::<u128> as fn(&mut Vec<u128>));
    std::hint::black_box(ballast::<(u32, u32)> as fn(&mut Vec<(u32, u32)>));
    std::hint::black_box(ballast::<(u64, u64)> as fn(&mut Vec<(u64, u64)>));
    std::hint::black_box(ballast::<[u8; 32]> as fn(&mut Vec<[u8; 32]>));
    std::hint::black_box(ballast::<(u64, u32)> as fn(&mut Vec<(u64, u32)>));
    std::hint::black_box(ballast::<[u64; 4]> as fn(&mut Vec<[u64; 4]>));
    std::hint::black_box(ballast::<(u8, u64)> as fn(&mut Vec<(u8, u64)>));
    std::hint::black_box(ballast::<(i32, u32, u32)> as fn(&mut Vec<(i32, u32, u32)>));
}
