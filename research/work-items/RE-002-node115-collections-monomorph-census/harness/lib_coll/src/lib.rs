#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

pub mod btree;
pub mod sort;
pub mod vd;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CopyU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for CopyU64<N> {
    fn default() -> Self { Self([0; N]) }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CopyU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for CopyU32<N> {
    fn default() -> Self { Self([0; N]) }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CopyU8<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for CopyU8<N> {
    fn default() -> Self { Self([0; N]) }
}

#[repr(C)]
#[derive(Clone)]
pub struct DropU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for DropU64<N> {
    fn default() -> Self { Self([0; N]) }
}
impl<const N: usize> Drop for DropU64<N> {
    #[inline(never)]
    fn drop(&mut self) {
        core::hint::black_box(&self.0);
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct DropU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for DropU32<N> {
    fn default() -> Self { Self([0; N]) }
}
impl<const N: usize> Drop for DropU32<N> {
    #[inline(never)]
    fn drop(&mut self) {
        core::hint::black_box(&self.0);
    }
}

pub fn run_all(n: usize) {
    btree::run_btree(n);
    vd::run_vd(n);
    sort::run_sort(n);
}
