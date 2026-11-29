#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

pub mod hb;
pub mod imap;
pub mod serde_de;
pub mod sys_btree;
pub mod sys_once;
pub mod sys_sort;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU8<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for CU8<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU16<const N: usize>(pub [u16; N]);
impl<const N: usize> Default for CU16<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU32<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for CU32<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for CU64<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C, align(16))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CU128<const N: usize>(pub [u128; N]);
impl<const N: usize> Default for CU128<N> { fn default() -> Self { Self([0; N]) } }

#[repr(C)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DU64<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for DU64<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU64<N> {
    #[inline(never)]
    fn drop(&mut self) { core::hint::black_box(&self.0); }
}

#[repr(C, align(16))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DU128<const N: usize>(pub [u128; N]);
impl<const N: usize> Default for DU128<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Drop for DU128<N> {
    #[inline(never)]
    fn drop(&mut self) { core::hint::black_box(&self.0); }
}

pub fn run_all(buf: &[u8]) {
    serde_de::run_serde_de(buf);
    hb::run_hb(buf.len());
    imap::run_imap(buf.len());
    sys_sort::run_sort(buf.len());
    sys_btree::run_btree(buf.len());
    sys_once::run_once(buf.len());
}
