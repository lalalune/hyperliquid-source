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
pub mod a {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    pub struct SplitBlock(pub Arc<ShA>, pub Arc<ShB>);
}
pub mod b {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct TwoHandles {
        p0: [u64; 38],
        a: Arc<ShA>,
        p1: [u64; 26],
        b: Arc<ShB>,
    }
}
pub mod c {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
}
pub mod c2 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
}
pub mod j {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
}
pub mod t {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
}
pub mod e {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    pub use tokio::sync::OwnedSemaphorePermit;
}
pub mod g {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    pub struct SplitBlock(pub Arc<ShA>, pub Arc<ShB>);
    opqm! { RollingWriter 22; }
    pub struct CountedSender(pub std::num::NonZeroU64, pub [u64; 4]);
    impl Drop for CountedSender {
        #[inline(never)]
        fn drop(&mut self) {
            if black_box(false) {
                panic!()
            }
            black_box(&mut self.1);
        }
    }
    pub struct StreamPeer {
        c: CountedSender,
        v: Vec<SplitBlock>,
        a: Arc<ShA>,
        w: Option<RollingWriter>,
        b: Arc<ShC>,
    }
}
pub mod d {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opqm! { WriterA 22; WriterB 22; }
    #[repr(C)]
    pub struct Line88 {
        a: [u64; 3],
        s: String,
        b: [u64; 5],
    }
    #[repr(C)]
    pub struct Line168<T> {
        a: [u64; 2],
        s: String,
        b: [u64; 10],
        t: T,
        c: [u64; 3],
    }
    #[repr(C)]
    pub struct LogA<T> {
        w: WriterA,
        v: T,
    }
    #[repr(C)]
    pub struct LogB<T> {
        w: WriterB,
        v: T,
    }
}
pub mod d2 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    pub struct Group(pub [u64; 3], pub Vec<Entry64>, pub u64);
    #[repr(C)]
    pub struct NodeMessage {
        v: Vec<Row40>,
        n: [u64; 8],
        m: Result<Vec<Group>, Plain>,
    }
}
pub mod d4 {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    #[repr(C)]
    pub struct VoteRow(pub Arc<ShA>, pub Arc<ShB>, pub [u64; 3]);
    #[repr(C)]
    pub struct VoteValue {
        s: String,
        m: L1Map<(), VoteRow>,
        x: [u64; 2],
        k: L1Map<u64, [u64; 3]>,
    }
}
pub mod r {
    use super::*;
    pub fn fill(x: u64) -> u64 {
        let mut x = x;
        fillm!(x);
        x
    }
    opq! { JobItem 3; }
    #[inline(never)]
    pub fn mkv(x: &u64) -> Vec<JobItem> {
        black_box(vec![JobItem([*x; 3])])
    }
    #[inline(never)]
    pub fn inst(p: &rayon::ThreadPool, x: &u64) -> Vec<JobItem> {
        p.install(|| mkv(x))
    }
    #[inline(never)]
    pub fn one(x: &u64) -> Result<(), StreamError> {
        if black_box(*x) > 3 {
            Err(stream_error(*x))
        } else {
            Ok(())
        }
    }
    #[inline(never)]
    pub fn inst3(p: &rayon::ThreadPool, x: &u64) -> Result<(), StreamError> {
        p.install(|| one(x))
    }
}
fn main() {
    rel_a(black_box(Arc::new(ShA(String::new()))));
    rel_rc(black_box(Rc::new(Rc1(Box::new(1u8)))));
    black_box(ch1());
    black_box(ch2());
    black_box(ch3());
    black_box(ch4());
    black_box(ch5());
    black_box(r::inst as usize);
    black_box(r::inst3 as usize);
    keepall();
}
pub mod k_a {
    use super::a::*;
    use super::*;
    pub fn k() {
        black_box(super::a::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<Result<Vec<SplitBlock>, StreamError>>
                as unsafe fn(*mut Result<Vec<SplitBlock>, StreamError>) as usize,
        );
    }
}
pub mod k_b {
    use super::b::*;
    use super::*;
    pub fn k() {
        black_box(super::b::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<TwoHandles> as unsafe fn(*mut TwoHandles) as usize);
    }
}
pub mod k_c {
    use super::c::*;
    use super::*;
    pub fn k() {
        black_box(super::c::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<(u64, u64, Sender<Msg>)> as unsafe fn(*mut (u64, u64, Sender<Msg>)) as usize,
        );
    }
}
pub mod k_c2 {
    use super::c2::*;
    use super::*;
    pub fn k() {
        black_box(super::c2::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<Counted<UnboundedSender<Msg>>> as unsafe fn(*mut Counted<UnboundedSender<Msg>>)
                as usize,
        );
    }
}
pub mod k_d {
    use super::d::*;
    use super::*;
    pub fn k() {
        black_box(super::d::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<Option<LogA<Tri<Vec<Line88>>>>> as unsafe fn(*mut Option<LogA<Tri<Vec<Line88>>>>)
                as usize,
        );
        black_box(
            std::ptr::drop_in_place::<Option<LogB<Tri<Vec<Line168<Tri<String>>>>>>>
                as unsafe fn(*mut Option<LogB<Tri<Vec<Line168<Tri<String>>>>>>) as usize,
        );
    }
}
pub mod k_d2 {
    use super::d2::*;
    use super::*;
    pub fn k() {
        black_box(super::d2::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<NodeMessage> as unsafe fn(*mut NodeMessage) as usize);
        black_box(
            std::ptr::drop_in_place::<Result<Vec<Group>, Plain>> as unsafe fn(*mut Result<Vec<Group>, Plain>) as usize,
        );
    }
}
pub mod k_d4 {
    use super::d4::*;
    use super::*;
    pub fn k() {
        black_box(super::d4::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<VoteValue> as unsafe fn(*mut VoteValue) as usize);
        black_box(std::ptr::drop_in_place::<L1Map<u64, [u64; 3]>> as unsafe fn(*mut L1Map<u64, [u64; 3]>) as usize);
    }
}
pub mod k_e {
    use super::e::*;
    use super::*;
    pub fn k() {
        black_box(super::e::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<(OwnedSemaphorePermit, OwnedSemaphorePermit)>
                as unsafe fn(*mut (OwnedSemaphorePermit, OwnedSemaphorePermit)) as usize,
        );
    }
}
pub mod k_g {
    use super::g::*;
    use super::*;
    pub fn k() {
        black_box(super::g::fill(black_box(1)));
        black_box(std::ptr::drop_in_place::<StreamPeer> as unsafe fn(*mut StreamPeer) as usize);
        black_box(std::ptr::drop_in_place::<Vec<SplitBlock>> as unsafe fn(*mut Vec<SplitBlock>) as usize);
    }
}
pub mod k_j {
    use super::j::*;
    use super::*;
    pub fn k() {
        black_box(super::j::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<JobResult<Result<(), StreamError>>>
                as unsafe fn(*mut JobResult<Result<(), StreamError>>) as usize,
        );
    }
}
pub mod k_t {
    use super::t::*;
    use super::*;
    pub fn k() {
        black_box(super::t::fill(black_box(1)));
        black_box(
            std::ptr::drop_in_place::<Option<Option<(Arc<ShC>, Instant)>>>
                as unsafe fn(*mut Option<Option<(Arc<ShC>, Instant)>>) as usize,
        );
    }
}
fn keepall() {
    k_a::k();
    k_b::k();
    k_c::k();
    k_c2::k();
    k_d::k();
    k_d2::k();
    k_d4::k();
    k_e::k();
    k_g::k();
    k_j::k();
    k_t::k();
}
