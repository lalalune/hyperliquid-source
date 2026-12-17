#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::Arc;

pub struct UnwTag<const ID: usize, const N: usize>(pub [u8; N]);
impl<const ID: usize, const N: usize> Drop for UnwTag<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

pub struct ArcPayA(pub [u64; 4]);
impl Drop for ArcPayA {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

pub struct ArcPayB(pub [u64; 5]);
impl Drop for ArcPayB {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

pub struct ArcPayC(pub [u64; 6]);
impl Drop for ArcPayC {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&mut self.0);
    }
}

#[inline(never)]
pub fn exercise_dep(flag: bool) {
    if !flag {
        let _ = black_box(Arc::new(ArcPayA([0; 4])));
        let _ = black_box(Arc::new(ArcPayB([0; 5])));
        let _ = black_box(Arc::new(ArcPayC([0; 6])));
    }
}
