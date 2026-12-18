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
pub enum Tri<T> {
    A(T),
    B,
    C,
}
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub type Hash = [u64; 4];
pub type Plain = (u8, [u64; 3]);
opq! { Entry64 8; }
pub enum StreamError {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5(u64, u64, u64, u64, u64, u64, u8),
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16(String, String),
    V17,
    V18,
    V19(String),
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32(String),
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
}
pub fn stream_error(i: u64) -> StreamError {
    match i {
        1 => StreamError::V16(String::new(), String::new()),
        2 => StreamError::V19(String::new()),
        3 => StreamError::V32(String::new()),
        4 => StreamError::V5(1, 2, 3, 4, 5, 6, 7),
        _ => StreamError::V0,
    }
}
pub enum JobResult<T> {
    None,
    Ok(T),
    Panic(Box<dyn Any + Send>),
}
pub mod s {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct HashIndex {
        v: Vec<[u64; 4]>,
        n: u64,
        m: L1Map<Hash, Arc<ShA>>,
    }
}
pub mod s2 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct HashIndex2 {
        m: L1Map<Hash, Arc<ShA>>,
        v: [u64; 7],
    }
}
pub mod r2 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct Row144 {
        a: [u64; 4],
        s: Vec<u8>,
        b: [u64; 11],
    }
    #[repr(C)]
    pub struct Elem136 {
        a: [u64; 3],
        v: Vec<Row144>,
        b: [u64; 11],
    }
    #[inline(never)]
    pub fn mk(x: &u64) -> Elem136 {
        Elem136 {
            a: [*x; 3],
            v: vec![Row144 {
                a: [*x; 4],
                s: vec![1u8],
                b: [0; 11],
            }],
            b: [0; 11],
        }
    }
    #[inline(never)]
    pub fn col(v: &[u64]) -> Vec<Elem136> {
        v.par_iter().map(mk).collect()
    }
}
pub mod r3 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct Elem48 {
        a: [u64; 3],
        v: Vec<[u64; 19]>,
    }
    #[inline(never)]
    pub fn mk3(x: &u64) -> Option<Elem48> {
        if black_box(*x) > 3 {
            Some(Elem48 {
                a: [*x; 3],
                v: vec![[*x; 19]],
            })
        } else {
            None
        }
    }
    #[inline(never)]
    pub fn col3(v: &[u64]) -> Vec<Elem48> {
        v.par_iter().filter_map(mk3).collect()
    }
}
pub mod d3 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opqm! { WriterC 22; }
    #[repr(C)]
    pub struct Val112 {
        v: Vec<r2::Row144>,
        b: [u64; 11],
    }
    pub struct Rec306 {
        s: String,
        m: L1Map<[u64; 3], Val112>,
        w: WriterC,
    }
}
pub mod e0 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opqm! { WriterX 22; }
    #[repr(C)]
    pub struct ValX {
        v: Vec<r2::Row144>,
        b: [u64; 11],
    }
    pub struct Rec306x {
        s: String,
        m: L1Map<[u64; 3], ValX>,
        w: WriterX,
    }
}
pub mod e1 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opqm! { WriterX 22; }
    #[repr(C)]
    pub struct ValX {
        v: Vec<r2::Row144>,
        b: [u64; 11],
    }
    pub struct Rec306x {
        s: String,
        m: L1Map<[u64; 3], ValX>,
        w: WriterX,
    }
}
pub mod e2 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opqm! { WriterX 22; }
    #[repr(C)]
    pub struct ValX {
        v: Vec<r2::Row144>,
        b: [u64; 11],
    }
    pub struct Rec306x {
        s: String,
        m: L1Map<[u64; 3], ValX>,
        w: WriterX,
    }
}
pub mod cm {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct ClientCache {
        p: [u64; 9],
        m: L1Map<u64, (Arc<ShA>, Arc<ShB>)>,
    }
}
fn main() {
    black_box(ch4());
    black_box(ch5());
    black_box(dr4 as usize);
    black_box(dr5 as usize);
    black_box(ch6());
    black_box(dr6 as usize);
    rel_u(black_box(Arc::new(ShU(vec![]))));
    black_box(r2::col as usize);
    black_box(r3::col3 as usize);
    rel_a(black_box(Arc::new(ShA(String::new()))));
    keepall();
}
pub mod k_cm {
    use super::cm::*;
    use super::*;
    pub fn k() {
        black_box(super::cm::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<ClientCache> as unsafe fn(*mut ClientCache) as usize);
        black_box(
            std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, (Arc<ShA>, Arc<ShB>)>>
                as unsafe fn(*mut std::collections::btree_map::IntoIter<u64, (Arc<ShA>, Arc<ShB>)>)
                as usize,
        );
    }
}
pub mod k_d3 {
    use super::d3::*;
    use super::*;
    pub fn k() {
        black_box(super::d3::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<Option<Rec306>> as unsafe fn(*mut Option<Rec306>) as usize);
        black_box(
            std::ptr::drop_in_place::<L1Map<[u64; 3], Val112>> as unsafe fn(*mut L1Map<[u64; 3], Val112>) as usize,
        );
    }
}
pub mod k_e0 {
    use super::e0::*;
    use super::*;
    pub fn k() {
        black_box(super::e0::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<Option<Rec306x>> as unsafe fn(*mut Option<Rec306x>) as usize);
        black_box(
            std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<[u64; 3], ValX>>
                as unsafe fn(*mut std::collections::btree_map::IntoIter<[u64; 3], ValX>) as usize,
        );
    }
}
pub mod k_e1 {
    use super::e1::*;
    use super::*;
    pub fn k() {
        black_box(super::e1::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<Option<Rec306x>> as unsafe fn(*mut Option<Rec306x>) as usize);
        black_box(
            std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<[u64; 3], ValX>>
                as unsafe fn(*mut std::collections::btree_map::IntoIter<[u64; 3], ValX>) as usize,
        );
        black_box(
            std::ptr::drop_in_place::<VecDeque<([u64; 3], ValX)>> as unsafe fn(*mut VecDeque<([u64; 3], ValX)>)
                as usize,
        );
    }
}
pub mod k_e2 {
    use super::e2::*;
    use super::*;
    pub fn k() {
        black_box(super::e2::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<Option<Rec306x>> as unsafe fn(*mut Option<Rec306x>) as usize);
        black_box(
            std::ptr::drop_in_place::<BTreeMap<[u64; 3], ValX>> as unsafe fn(*mut BTreeMap<[u64; 3], ValX>) as usize,
        );
        black_box(
            std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<[u64; 3], ValX>>
                as unsafe fn(*mut std::collections::btree_map::IntoIter<[u64; 3], ValX>) as usize,
        );
    }
}
pub mod k_s {
    use super::s::*;
    use super::*;
    pub fn k() {
        black_box(super::s::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<HashIndex> as unsafe fn(*mut HashIndex) as usize);
    }
}
pub mod k_s2 {
    use super::s2::*;
    use super::*;
    pub fn k() {
        black_box(super::s2::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<HashIndex2> as unsafe fn(*mut HashIndex2) as usize);
        black_box(std::ptr::drop_in_place::<L1Map<Hash, Arc<ShA>>> as unsafe fn(*mut L1Map<Hash, Arc<ShA>>) as usize);
        black_box(
            std::ptr::drop_in_place::<VecDeque<(Hash, Arc<ShA>)>> as unsafe fn(*mut VecDeque<(Hash, Arc<ShA>)>)
                as usize,
        );
        black_box(
            std::ptr::drop_in_place::<BTreeMap<Hash, Arc<ShA>>> as unsafe fn(*mut BTreeMap<Hash, Arc<ShA>>) as usize,
        );
    }
}
fn keepall() {
    k_cm::k();
    k_d3::k();
    k_e0::k();
    k_e1::k();
    k_e2::k();
    k_s::k();
    k_s2::k();
}
