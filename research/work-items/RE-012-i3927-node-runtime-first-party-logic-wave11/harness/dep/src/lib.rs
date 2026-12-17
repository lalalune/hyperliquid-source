#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::Arc;

#[repr(C)]
pub struct UnwTag<const ID: usize, const BYTES: usize> {
    pub pad: [u8; BYTES],
}
impl<const ID: usize, const BYTES: usize> Drop for UnwTag<ID, BYTES> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box((ID, self));
    }
}

#[repr(u64)]
pub enum DepNiche2 {
    A = 0,
    B = 1,
}

#[repr(C)]
pub struct GotDrop48 {
    pub n: DepNiche2,
    pub pad: [u64; 5],
}
impl Drop for GotDrop48 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

#[repr(C)]
pub struct GotDropString {
    pub s: String,
}
impl Drop for GotDropString {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

pub struct ArcPayA(pub Vec<u8>);
pub struct ArcPayB(pub Vec<u16>);
pub struct ArcPayC(pub Vec<u32>);
pub struct ArcPayD(pub Vec<u64>);
pub struct ArcPayE(pub Vec<u128>);

#[inline(never)]
pub fn exercise_dep() {
    let mut a = Arc::new(ArcPayA(vec![1u8]));
    let mut b = Arc::new(ArcPayB(vec![2u16]));
    let mut c = Arc::new(ArcPayC(vec![3u32]));
    let mut d = Arc::new(ArcPayD(vec![4u64]));
    let mut e = Arc::new(ArcPayE(vec![5u128]));
    let mut g = GotDrop48 {
        n: DepNiche2::A,
        pad: [0; 5],
    };
    let mut gs = GotDropString { s: String::new() };
    black_box((&mut a, &mut b, &mut c, &mut d, &mut e, &mut g, &mut gs));
    drop((a, b, c, d, e, g, gs));
}
