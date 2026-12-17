#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::hint::black_box;
use std::sync::Arc;

#[repr(C)]
pub struct UnwTag<const ID: usize, const BYTES: usize> {
    pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> UnwTag<ID, BYTES> {
    pub fn zeroed() -> Self {
        Self { pad: [0u8; BYTES] }
    }
}
impl<const ID: usize, const BYTES: usize> Drop for UnwTag<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box((ID, self));
    }
}

#[repr(C)]
pub struct GotDrop40B {
    pub b: bool,
    pub pad: [u8; 7],
    pub pad2: [u64; 4],
}
impl Drop for GotDrop40B {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable unwind marker");
        }
        black_box(self);
    }
}

pub struct ArcPayA(pub Vec<u8>);
pub struct ArcPayB(pub Vec<u16>);
pub struct ArcPayC(pub Vec<u32>);
pub struct ArcPayD(pub Vec<u64>);
pub struct ArcPayE(pub Vec<u128>);
pub struct ArcPayF(pub Vec<i16>);
pub struct ArcPayG(pub Vec<i32>);

#[inline(never)]
pub fn exercise_dep() {
    let mut a = Arc::new(ArcPayA(vec![1u8]));
    let mut b = Arc::new(ArcPayB(vec![2u16]));
    let mut c = Arc::new(ArcPayC(vec![3u32]));
    let mut d = Arc::new(ArcPayD(vec![4u64]));
    let mut e = Arc::new(ArcPayE(vec![5u128]));
    let mut f = Arc::new(ArcPayF(vec![6i16]));
    let mut g = Arc::new(ArcPayG(vec![7i32]));
    black_box((&mut a, &mut b, &mut c, &mut d, &mut e, &mut f, &mut g));
    let mut gd = GotDrop40B {
        b: false,
        pad: [0; 7],
        pad2: [0; 4],
    };
    black_box(&mut gd);
}
