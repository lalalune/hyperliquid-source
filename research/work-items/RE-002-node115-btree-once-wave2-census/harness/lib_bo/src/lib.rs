#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

pub mod btree2;
pub mod once_tl;
pub mod sort2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CU8<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for CU8<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CU16<const N: usize>(pub [u16; N]);
impl<const N: usize> Default for CU16<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for CU32<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for CU64<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct CU128<const N: usize>(pub [u128; N]);
impl<const N: usize> Default for CU128<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone)]
pub struct DU8<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for DU8<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU8<N> { #[inline(never)] fn drop(&mut self) { core::hint::black_box(&self.0); } }

#[repr(C)]
#[derive(Clone)]
pub struct DU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for DU32<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU32<N> { #[inline(never)] fn drop(&mut self) { core::hint::black_box(&self.0); } }

#[repr(C)]
#[derive(Clone)]
pub struct DU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for DU64<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU64<N> { #[inline(never)] fn drop(&mut self) { core::hint::black_box(&self.0); } }

#[repr(C, align(16))]
#[derive(Clone)]
pub struct DU128<const N: usize>(pub [u128; N]);
impl<const N: usize> Default for DU128<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU128<N> { #[inline(never)] fn drop(&mut self) { core::hint::black_box(&self.0); } }

pub fn run_all(n: usize) {
    sort2::run_sort2(n);
    btree2::run_btree2(n);
    once_tl::run_once_tl(n);
}
