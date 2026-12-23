//! Unstable sort of 0xb8-byte rows keyed by a 32-byte hash (node 115 ipnsort at 0x5bd0a80).
//!
//! The sort helpers (ipnsort, quicksort, heapsort, median3_rec, insertion sort) must share one codegen unit, so that
//! LLVM drops their unused comparison-closure argument, while core::ptr's swap_nonoverlapping_chunks::<8> must stay
//! in another unit, so that the row swap of the inlined reverse is not vectorised. The filler functions are a build
//! device that sizes the units for that partition (see README); they are not a claim about the node.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A 32-byte hash, then a word-sized tag with spare values (as in RE-002-i3929-core-sort-layouts).
#[repr(C)]
pub struct RowB8(pub [u8; 32], pub Option<u64>, pub [u64; 17]);

#[inline(never)]
pub fn hash_b8_un(v: &mut Vec<RowB8>) {
    v.sort_unstable_by(|a, b| a.0.cmp(&b.0));
}

fn main() {
    black_box(hash_b8_un as fn(&mut Vec<RowB8>));
    black_box(f0 as fn(&mut [u64]) -> u64);
    black_box(f1 as fn(&mut [u64]) -> u64);
    black_box(f2 as fn(&mut [u64]) -> u64);
    black_box(f3 as fn(&mut [u64]) -> u64);
    black_box(f4 as fn(&mut [u64]) -> u64);
    black_box(f5 as fn(&mut [u64]) -> u64);
    black_box(f6 as fn(&mut [u64]) -> u64);
    black_box(f7 as fn(&mut [u64]) -> u64);
    black_box(f8 as fn(&mut [u64]) -> u64);
    black_box(f9 as fn(&mut [u64]) -> u64);
    black_box(f10 as fn(&mut [u64]) -> u64);
    black_box(f11 as fn(&mut [u64]) -> u64);
    black_box(f12 as fn(&mut [u64]) -> u64);
    black_box(f13 as fn(&mut [u64]) -> u64);
    black_box(f14 as fn(&mut [u64]) -> u64);
    black_box(f15 as fn(&mut [u64]) -> u64);
    black_box(f16 as fn(&mut [u64]) -> u64);
    black_box(f17 as fn(&mut [u64]) -> u64);
    black_box(f18 as fn(&mut [u64]) -> u64);
    black_box(f19 as fn(&mut [u64]) -> u64);
    black_box(f20 as fn(&mut [u64]) -> u64);
    black_box(f21 as fn(&mut [u64]) -> u64);
    black_box(f22 as fn(&mut [u64]) -> u64);
    black_box(f23 as fn(&mut [u64]) -> u64);
    black_box(f24 as fn(&mut [u64]) -> u64);
    black_box(f25 as fn(&mut [u64]) -> u64);
    black_box(f26 as fn(&mut [u64]) -> u64);
    black_box(f27 as fn(&mut [u64]) -> u64);
    black_box(f28 as fn(&mut [u64]) -> u64);
    black_box(f29 as fn(&mut [u64]) -> u64);
    black_box(f30 as fn(&mut [u64]) -> u64);
    black_box(f31 as fn(&mut [u64]) -> u64);
    black_box(f32 as fn(&mut [u64]) -> u64);
    black_box(f33 as fn(&mut [u64]) -> u64);
    black_box(f34 as fn(&mut [u64]) -> u64);
    black_box(f35 as fn(&mut [u64]) -> u64);
    black_box(f36 as fn(&mut [u64]) -> u64);
    black_box(f37 as fn(&mut [u64]) -> u64);
    black_box(f38 as fn(&mut [u64]) -> u64);
    black_box(f39 as fn(&mut [u64]) -> u64);
    black_box(f40 as fn(&mut [u64]) -> u64);
    black_box(f41 as fn(&mut [u64]) -> u64);
    black_box(f42 as fn(&mut [u64]) -> u64);
    black_box(f43 as fn(&mut [u64]) -> u64);
    black_box(f44 as fn(&mut [u64]) -> u64);
    black_box(f45 as fn(&mut [u64]) -> u64);
    black_box(f46 as fn(&mut [u64]) -> u64);
    black_box(f47 as fn(&mut [u64]) -> u64);
    black_box(f48 as fn(&mut [u64]) -> u64);
    black_box(f49 as fn(&mut [u64]) -> u64);
    black_box(f50 as fn(&mut [u64]) -> u64);
    black_box(f51 as fn(&mut [u64]) -> u64);
    black_box(f52 as fn(&mut [u64]) -> u64);
    black_box(f53 as fn(&mut [u64]) -> u64);
    black_box(f54 as fn(&mut [u64]) -> u64);
    black_box(f55 as fn(&mut [u64]) -> u64);
    black_box(f56 as fn(&mut [u64]) -> u64);
    black_box(f57 as fn(&mut [u64]) -> u64);
    black_box(f58 as fn(&mut [u64]) -> u64);
    black_box(f59 as fn(&mut [u64]) -> u64);
    black_box(y::yf0 as fn(&mut [u64]) -> u64);
    black_box(y::yf1 as fn(&mut [u64]) -> u64);
    black_box(y::yf2 as fn(&mut [u64]) -> u64);
    black_box(y::yf3 as fn(&mut [u64]) -> u64);
    black_box(y::yf4 as fn(&mut [u64]) -> u64);
    black_box(y::yf5 as fn(&mut [u64]) -> u64);
    black_box(y::yf6 as fn(&mut [u64]) -> u64);
    black_box(y::yf7 as fn(&mut [u64]) -> u64);
    black_box(y::yf8 as fn(&mut [u64]) -> u64);
    black_box(y::yf9 as fn(&mut [u64]) -> u64);
    black_box(y::yf10 as fn(&mut [u64]) -> u64);
    black_box(y::yf11 as fn(&mut [u64]) -> u64);
    black_box(y::yf12 as fn(&mut [u64]) -> u64);
    black_box(y::yf13 as fn(&mut [u64]) -> u64);
    black_box(y::yf14 as fn(&mut [u64]) -> u64);
    black_box(y::yf15 as fn(&mut [u64]) -> u64);
    black_box(y::yf16 as fn(&mut [u64]) -> u64);
    black_box(y::yf17 as fn(&mut [u64]) -> u64);
    black_box(y::yf18 as fn(&mut [u64]) -> u64);
    black_box(y::yf19 as fn(&mut [u64]) -> u64);
    black_box(y::yf20 as fn(&mut [u64]) -> u64);
    black_box(y::yf21 as fn(&mut [u64]) -> u64);
    black_box(y::yf22 as fn(&mut [u64]) -> u64);
    black_box(y::yf23 as fn(&mut [u64]) -> u64);
    black_box(y::ytail as fn(&mut [u64]) -> u64);
}

#[inline(never)]
pub fn f0(x: &mut [u64]) -> u64 {
    let mut a = 1;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(3).rotate_left(1) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f1(x: &mut [u64]) -> u64 {
    let mut a = 8;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(5).rotate_left(2) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f2(x: &mut [u64]) -> u64 {
    let mut a = 15;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(7).rotate_left(3) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f3(x: &mut [u64]) -> u64 {
    let mut a = 22;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(9).rotate_left(4) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f4(x: &mut [u64]) -> u64 {
    let mut a = 29;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(11).rotate_left(5) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f5(x: &mut [u64]) -> u64 {
    let mut a = 36;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(13).rotate_left(6) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f6(x: &mut [u64]) -> u64 {
    let mut a = 43;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(15).rotate_left(7) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f7(x: &mut [u64]) -> u64 {
    let mut a = 50;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(17).rotate_left(8) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f8(x: &mut [u64]) -> u64 {
    let mut a = 57;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(19).rotate_left(9) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f9(x: &mut [u64]) -> u64 {
    let mut a = 64;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(21).rotate_left(10) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f10(x: &mut [u64]) -> u64 {
    let mut a = 71;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(23).rotate_left(11) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f11(x: &mut [u64]) -> u64 {
    let mut a = 78;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(25).rotate_left(12) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f12(x: &mut [u64]) -> u64 {
    let mut a = 85;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(27).rotate_left(13) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f13(x: &mut [u64]) -> u64 {
    let mut a = 92;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(29).rotate_left(14) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f14(x: &mut [u64]) -> u64 {
    let mut a = 99;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(31).rotate_left(15) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f15(x: &mut [u64]) -> u64 {
    let mut a = 106;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(33).rotate_left(16) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f16(x: &mut [u64]) -> u64 {
    let mut a = 113;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(35).rotate_left(17) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f17(x: &mut [u64]) -> u64 {
    let mut a = 120;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(37).rotate_left(18) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f18(x: &mut [u64]) -> u64 {
    let mut a = 127;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(39).rotate_left(19) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f19(x: &mut [u64]) -> u64 {
    let mut a = 134;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(41).rotate_left(20) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f20(x: &mut [u64]) -> u64 {
    let mut a = 141;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(43).rotate_left(21) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f21(x: &mut [u64]) -> u64 {
    let mut a = 148;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(45).rotate_left(22) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f22(x: &mut [u64]) -> u64 {
    let mut a = 155;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(47).rotate_left(23) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f23(x: &mut [u64]) -> u64 {
    let mut a = 162;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(49).rotate_left(24) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f24(x: &mut [u64]) -> u64 {
    let mut a = 169;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(51).rotate_left(25) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f25(x: &mut [u64]) -> u64 {
    let mut a = 176;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(53).rotate_left(26) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f26(x: &mut [u64]) -> u64 {
    let mut a = 183;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(55).rotate_left(27) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f27(x: &mut [u64]) -> u64 {
    let mut a = 190;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(57).rotate_left(28) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f28(x: &mut [u64]) -> u64 {
    let mut a = 197;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(59).rotate_left(29) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f29(x: &mut [u64]) -> u64 {
    let mut a = 204;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(61).rotate_left(30) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f30(x: &mut [u64]) -> u64 {
    let mut a = 211;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(63).rotate_left(31) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f31(x: &mut [u64]) -> u64 {
    let mut a = 218;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(65).rotate_left(32) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f32(x: &mut [u64]) -> u64 {
    let mut a = 225;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(67).rotate_left(33) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f33(x: &mut [u64]) -> u64 {
    let mut a = 232;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(69).rotate_left(34) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f34(x: &mut [u64]) -> u64 {
    let mut a = 239;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(71).rotate_left(35) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f35(x: &mut [u64]) -> u64 {
    let mut a = 246;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(73).rotate_left(36) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f36(x: &mut [u64]) -> u64 {
    let mut a = 253;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(75).rotate_left(37) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f37(x: &mut [u64]) -> u64 {
    let mut a = 260;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(77).rotate_left(38) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f38(x: &mut [u64]) -> u64 {
    let mut a = 267;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(79).rotate_left(39) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f39(x: &mut [u64]) -> u64 {
    let mut a = 274;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(81).rotate_left(40) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f40(x: &mut [u64]) -> u64 {
    let mut a = 281;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(83).rotate_left(41) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f41(x: &mut [u64]) -> u64 {
    let mut a = 288;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(85).rotate_left(42) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f42(x: &mut [u64]) -> u64 {
    let mut a = 295;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(87).rotate_left(43) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f43(x: &mut [u64]) -> u64 {
    let mut a = 302;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(89).rotate_left(44) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f44(x: &mut [u64]) -> u64 {
    let mut a = 309;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(91).rotate_left(45) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f45(x: &mut [u64]) -> u64 {
    let mut a = 316;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(93).rotate_left(46) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f46(x: &mut [u64]) -> u64 {
    let mut a = 323;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(95).rotate_left(47) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f47(x: &mut [u64]) -> u64 {
    let mut a = 330;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(97).rotate_left(48) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f48(x: &mut [u64]) -> u64 {
    let mut a = 337;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(99).rotate_left(49) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f49(x: &mut [u64]) -> u64 {
    let mut a = 344;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(101).rotate_left(50) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f50(x: &mut [u64]) -> u64 {
    let mut a = 351;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(103).rotate_left(51) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f51(x: &mut [u64]) -> u64 {
    let mut a = 358;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(105).rotate_left(52) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f52(x: &mut [u64]) -> u64 {
    let mut a = 365;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(107).rotate_left(53) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f53(x: &mut [u64]) -> u64 {
    let mut a = 372;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(109).rotate_left(54) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f54(x: &mut [u64]) -> u64 {
    let mut a = 379;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(111).rotate_left(55) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f55(x: &mut [u64]) -> u64 {
    let mut a = 386;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(113).rotate_left(56) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f56(x: &mut [u64]) -> u64 {
    let mut a = 393;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(115).rotate_left(57) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f57(x: &mut [u64]) -> u64 {
    let mut a = 400;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(117).rotate_left(58) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f58(x: &mut [u64]) -> u64 {
    let mut a = 407;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(119).rotate_left(59) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn f59(x: &mut [u64]) -> u64 {
    let mut a = 414;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(121).rotate_left(60) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

/// A second filler module, sized so that it takes core::ptr's unit instead of the sort unit.
pub mod y {

#[inline(never)]
pub fn yf0(x: &mut [u64]) -> u64 {
    let mut a = 1;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(3).rotate_left(1) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf1(x: &mut [u64]) -> u64 {
    let mut a = 8;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(5).rotate_left(2) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf2(x: &mut [u64]) -> u64 {
    let mut a = 15;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(7).rotate_left(3) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf3(x: &mut [u64]) -> u64 {
    let mut a = 22;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(9).rotate_left(4) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf4(x: &mut [u64]) -> u64 {
    let mut a = 29;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(11).rotate_left(5) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf5(x: &mut [u64]) -> u64 {
    let mut a = 36;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(13).rotate_left(6) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf6(x: &mut [u64]) -> u64 {
    let mut a = 43;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(15).rotate_left(7) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf7(x: &mut [u64]) -> u64 {
    let mut a = 50;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(17).rotate_left(8) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf8(x: &mut [u64]) -> u64 {
    let mut a = 57;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(19).rotate_left(9) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf9(x: &mut [u64]) -> u64 {
    let mut a = 64;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(21).rotate_left(10) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf10(x: &mut [u64]) -> u64 {
    let mut a = 71;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(23).rotate_left(11) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf11(x: &mut [u64]) -> u64 {
    let mut a = 78;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(25).rotate_left(12) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf12(x: &mut [u64]) -> u64 {
    let mut a = 85;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(27).rotate_left(13) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf13(x: &mut [u64]) -> u64 {
    let mut a = 92;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(29).rotate_left(14) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf14(x: &mut [u64]) -> u64 {
    let mut a = 99;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(31).rotate_left(15) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf15(x: &mut [u64]) -> u64 {
    let mut a = 106;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(33).rotate_left(16) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf16(x: &mut [u64]) -> u64 {
    let mut a = 113;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(35).rotate_left(17) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf17(x: &mut [u64]) -> u64 {
    let mut a = 120;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(37).rotate_left(18) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf18(x: &mut [u64]) -> u64 {
    let mut a = 127;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(39).rotate_left(19) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf19(x: &mut [u64]) -> u64 {
    let mut a = 134;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(41).rotate_left(20) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf20(x: &mut [u64]) -> u64 {
    let mut a = 141;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(43).rotate_left(21) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf21(x: &mut [u64]) -> u64 {
    let mut a = 148;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(45).rotate_left(22) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf22(x: &mut [u64]) -> u64 {
    let mut a = 155;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(47).rotate_left(23) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn yf23(x: &mut [u64]) -> u64 {
    let mut a = 162;
    for (i, v) in x.iter_mut().enumerate() {
        *v = v.wrapping_mul(49).rotate_left(24) ^ a;
        a = a.wrapping_add(*v >> (i % 7));
    }
    a
}

#[inline(never)]
pub fn ytail(x: &mut [u64]) -> u64 {
    x.iter().fold(0u64, |a, b| a ^ b.rotate_left(3))
}
}
