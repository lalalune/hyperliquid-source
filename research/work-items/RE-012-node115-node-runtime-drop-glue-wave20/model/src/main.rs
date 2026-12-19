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


pub mod g3 {
    use super::*;
    opq! { BigA 101; BigB 120; BigC 30; BigD 10; }
    pub struct PA { pub x: BigA, pub y: BigC }
    pub struct PB { pub y: BigB, pub z: BigD }
    pub enum E { A(PA), B(PB) }
    #[repr(C)]
    pub struct Holder { pub opt: Option<E>, pub reg: Reg }
    #[inline(never)]
    pub fn mk(x: u64) -> Holder {
        
        Holder { opt: if x == 1 { Some(E::A(PA { x: BigA([x; 101]), y: BigC([x; 30]) })) } else { Some(E::B(PB { y: BigB([x; 120]), z: BigD([x; 10]) })) }, reg: Reg { name: String::new(), module: "m" } }
    }
    #[inline(never)] pub fn u1(x: Option<E>) { drop(x) }
    #[inline(never)] pub fn u2(x: E) { drop(x) }
    pub fn k() {
        black_box(std::ptr::drop_in_place::<Holder> as unsafe fn(*mut Holder) as usize);
        black_box(std::ptr::drop_in_place::<E> as unsafe fn(*mut E) as usize);
        black_box(std::ptr::drop_in_place::<Reg> as unsafe fn(*mut Reg) as usize);
        u1(black_box(mk(black_box(4)).opt));
        u2(black_box(mk(black_box(5))).opt.unwrap());
        drop(black_box(mk(black_box(3))));
    }
}

pub mod g5 {
    use super::*;
    use std::collections::HashSet;
    opqm! { WriterX 22; }
    pub struct A { pub s: String, pub z: [u64; 4], pub e: Option<anyhow::Error>, pub y: [u64; 2] }
    pub struct S425 {
        pub s1: HashSet<[u64; 5]>,
        pub p1: (&'static str, u64),
        pub s2: HashSet<[u64; 4]>,
        pub name: String,
        pub a: Option<A>,
        pub s3: HashSet<[u8; 17]>,
        pub w: Option<WriterX>,
        pub s4: HashSet<[u64; 4]>,
    }
    #[inline(never)] pub fn uw(x: Option<WriterX>) { drop(x) }
    #[inline(never)] pub fn uw2(x: (WriterX, u64)) { drop(x) }
    #[inline(never)]
    pub fn mk(x: u64) -> S425 {
        S425 { p1: ("a", x), s1: HashSet::new(), s2: HashSet::new(), name: String::new(), a: None, s3: HashSet::new(), w: None, s4: HashSet::new() }
    }
    pub fn k() {
        black_box(std::ptr::drop_in_place::<std::sync::RwLock<S425>> as unsafe fn(*mut std::sync::RwLock<S425>) as usize);
        black_box(std::ptr::drop_in_place::<WriterX> as unsafe fn(*mut WriterX) as usize);
        drop(black_box(std::sync::RwLock::new(mk(black_box(1)))));
        uw(None);
    }
}
fn main() {
    up::g1::k();
    g3::k();
    g5::k();
}
