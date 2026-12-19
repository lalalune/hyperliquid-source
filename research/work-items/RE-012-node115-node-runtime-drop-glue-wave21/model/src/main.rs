pub use rayon::prelude::*;
pub use std::any::Any;
pub use std::borrow::Cow;
pub use std::collections::*;
pub use std::hint::black_box;
pub use std::rc::Rc;
pub use std::sync::Arc;
pub use std::time::Instant;
pub use up::*;
pub mod al {
    #[global_allocator]
    static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
macro_rules! opq { ($($n:ident $w:expr;)*) => { $(
  pub struct $n(pub [u64;$w]);
  impl Drop for $n { #[inline(never)] fn drop(&mut self){ if black_box(false){ panic!() } black_box(&mut self.0); } } )* } }
macro_rules! opqs { ($($n:ident $w:expr;)*) => { $(
  pub struct $n(pub String, pub [u64;$w-3]);
  impl Drop for $n { #[inline(never)] fn drop(&mut self){ if black_box(false){ panic!() } black_box(&mut self.0); } } )* } }
macro_rules! opqn { ($($n:ident $w:expr;)*) => { $(
  pub struct $n(pub [u64;$w]);
  impl Drop for $n { #[inline(never)] fn drop(&mut self){ black_box(&mut self.0); } } )* } }
macro_rules! opqm { ($($n:ident $w:expr;)*) => { $(
  pub struct $n(pub std::mem::ManuallyDrop<String>, pub [u64;$w-3]);
  impl Drop for $n { #[inline(never)] fn drop(&mut self){ if black_box(false){ panic!() } black_box(&mut self.1); } } )* } }
macro_rules! f4 {
    ($x:ident) => {
        $x = black_box($x ^ 7).wrapping_mul(31);
        $x = black_box($x ^ 9).wrapping_add(31);
        $x = black_box($x ^ 1).rotate_left(3);
        $x = black_box($x ^ 5).wrapping_sub(3);
    };
}
macro_rules! f16 {
    ($x:ident) => {
        f4!($x);
        f4!($x);
        f4!($x);
        f4!($x);
    };
}
macro_rules! f64m {
    ($x:ident) => {
        f16!($x);
        f16!($x);
        f16!($x);
        f16!($x);
    };
}
macro_rules! fillm {
    ($x:ident) => {
        f64m!($x);
        f64m!($x);
        f64m!($x);
        f64m!($x);
        f64m!($x);
        f64m!($x);
    };
}


pub mod g7 {
    use super::*;
    #[repr(C)]
    pub struct S { pub a: [u64; 2], pub v: Vec<u32>, pub m: BTreeSet<u32> }
    pub struct Inner(pub [u64; 512]);
    impl std::future::Future for Inner {
        type Output = u64;
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<u64> { std::task::Poll::Ready(black_box(self.0[0])) }
    }
    impl Drop for Inner { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!() } black_box(&mut self.0); } }
    #[inline(never)] pub fn mk() -> Inner { Inner(black_box([0; 512])) }
    pub async fn f(s: S, k: u64, j: [u64; 2]) -> u64 { black_box(j); let r = mk().await; black_box(&s); black_box(k); r }
    pub fn k() {
        let s = S { a: [1, 2], v: black_box(vec![1]), m: black_box(BTreeSet::new()) };
        let fut = f(s, 7, [1, 2]);
        black_box(std::ptr::drop_in_place::<S> as unsafe fn(*mut S) as usize);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        black_box(rt.block_on(fut));
    }
}
fn main() {
    g7::k();
}
