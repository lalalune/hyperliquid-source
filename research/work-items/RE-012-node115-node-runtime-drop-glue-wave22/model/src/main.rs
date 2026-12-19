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


pub mod g8 {
    use super::*;
    opq! { Y 3; }
    #[repr(C)]
    pub struct J { pub h: u64, pub v: Vec<Vec<Y>>, pub t: [u64; 8] }
    pub struct R { pub x: std::num::NonZeroU64, pub a: Arc<ShU>, pub s: String }
    #[inline(never)] pub fn work(j: J) -> Option<R> {
        if black_box(j.v.len()) == 0 { None } else { Some(R { a: Arc::new(ShU(vec![j.t[1]])), s: String::new(), x: std::num::NonZeroU64::new(j.h | 1).unwrap() }) }
    }
    #[inline(never)] pub fn run(v: J, w: J) -> (Option<R>, Option<R>) {
        rayon::join(|| work(v), || work(w))
    }
    pub fn k() { black_box(run(J { h: 1, v: black_box(Vec::new()), t: [0; 8] }, J { h: 2, v: black_box(Vec::new()), t: [0; 8] })); }
}
fn main() {
    g8::k();
}
