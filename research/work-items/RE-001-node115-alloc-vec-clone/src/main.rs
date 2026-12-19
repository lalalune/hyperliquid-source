//! Vec<T>::clone for elements whose clone and drop are out-of-line calls that may unwind.
//! Each element type has two users: a slice to_vec and a Vec clone. The program is compiled, never run;
//! ocl and odrop stay undefined (the link ignores unresolved symbols) so that nothing is known about them.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as b;
unsafe extern "Rust" {
    fn ocl(d: *mut u64, s: *const u64, n: usize);
    fn odrop(p: *mut u64);
}
/// N words, 16-byte aligned.
#[repr(C, align(16))]
pub struct A<const N: usize>([u64; N]);
impl<const N: usize> Clone for A<N> {
    #[inline(never)]
    fn clone(&self) -> Self {
        let mut r = A([0; N]);
        unsafe { ocl(r.0.as_mut_ptr(), self.0.as_ptr(), N) };
        r
    }
}
impl<const N: usize> Drop for A<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { odrop(self.0.as_mut_ptr()) }
    }
}
/// N words, 8-byte aligned.
#[repr(C)]
pub struct T<const N: usize>([u64; N]);
impl<const N: usize> Clone for T<N> {
    #[inline(never)]
    fn clone(&self) -> Self {
        let mut r = T([0; N]);
        unsafe { ocl(r.0.as_mut_ptr(), self.0.as_ptr(), N) };
        r
    }
}
impl<const N: usize> Drop for T<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { odrop(self.0.as_mut_ptr()) }
    }
}
macro_rules! users {
    ($slice:ident, $vec:ident, $t:ty) => {
        #[inline(never)]
        pub fn $slice(v: &[$t]) -> Vec<$t> {
            v.to_vec()
        }
        #[inline(never)]
        pub fn $vec(v: &Vec<$t>) -> Vec<$t> {
            v.clone()
        }
    };
}
users!(slice_a42, vec_a42, A<42>);
users!(slice_t21, vec_t21, T<21>);
users!(slice_t96, vec_t96, T<96>);
fn main() {
    b(slice_a42 as fn(_) -> _);
    b(vec_a42 as fn(_) -> _);
    b(slice_t21 as fn(_) -> _);
    b(vec_t21 as fn(_) -> _);
    b(slice_t96 as fn(_) -> _);
    b(vec_t96 as fn(_) -> _);
}
