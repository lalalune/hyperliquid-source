use std::marker::PhantomData;

pub trait Source<T> { fn pull(words: *mut u64) -> Option<T>; }
pub struct It<T, S, const N: usize>(pub [u64; N], pub PhantomData<(T, S)>);
impl<T, S: Source<T>, const N: usize> Iterator for It<T, S, N> {
    type Item = T;
    #[inline]
    fn next(&mut self) -> Option<T> { S::pull(self.0.as_mut_ptr()) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { X(u64), Y(u64) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key { A(u64), B(Side), C(u64), D, E(u8) }
const _: () = assert!(std::mem::size_of::<Key>() == 16);

pub mod sorts { use super::*;
    pub fn s6(v: &mut [Key]) { v.sort() }
    pub fn s5(v: &mut [[u8; 20]]) { v.sort() }
    pub fn s7(v: &mut [&u64]) { v.sort() }
    pub fn s8(v: &mut [[u8; 4]]) { v.sort() }
    pub fn s9(v: &mut [&u32]) { v.sort() }
    pub fn s10(v: &mut [u64]) { v.sort() }
}
