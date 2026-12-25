//! Fork-join calls from outside a pool, with owning producers and several result layouts.
use rayon_core::{join, join_context, ThreadPool, ThreadPoolBuilder};
use std::{collections::LinkedList, hint::black_box, mem};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

/// Owns the elements of a borrowed slice, like the producer of a vector drain.
struct Drain<T: Send + 'static>(&'static mut [T]);
impl<T: Send + 'static> Drop for Drain<T> {
    fn drop(&mut self) {
        let rest = mem::take(&mut self.0);
        unsafe { std::ptr::drop_in_place(rest) }
    }
}
type W = &'static u64;
#[derive(Clone, Copy)]
struct Split { left: usize, min: usize }
trait Make: Send { fn make(n: usize) -> Self; }
impl<T: Send> Make for LinkedList<Vec<T>> { #[inline(never)] fn make(_: usize) -> Self { black_box(LinkedList::new()) } }
/// Five unit states.
#[derive(Clone, Copy)]
pub enum Five { A, B, C, D, E }
impl Make for Five { #[inline(never)] fn make(n: usize) -> Self { black_box([Five::A, Five::B, Five::C, Five::D, Five::E])[n] } }
impl Make for () { #[inline(never)] fn make(n: usize) { black_box(n); } }
impl Make for bool { #[inline(never)] fn make(n: usize) -> Self { black_box(n > 1) } }
impl Make for u64 { #[inline(never)] fn make(n: usize) -> Self { black_box(n as u64) } }
impl Make for Vec<u64> { #[inline(never)] fn make(n: usize) -> Self { black_box(vec![1; n]) } }
impl Make for (u64, u64) { #[inline(never)] fn make(n: usize) -> Self { black_box((n as _, n as _)) } }
impl Make for Option<u64> { #[inline(never)] fn make(n: usize) -> Self { black_box((n > 1).then_some(1)) } }
/// Start, length and count of written results.
pub struct Written(*mut u64, usize, usize);
unsafe impl Send for Written {}
impl Drop for Written { fn drop(&mut self) { unsafe { std::ptr::slice_from_raw_parts_mut(self.0.cast::<String>(), self.2).drop_in_place() } } }
impl Make for Written { #[inline(never)] fn make(n: usize) -> Self { black_box(Written(std::ptr::dangling_mut(), n, 0)) } }
/// Three states, up to 24 bytes of payload.
pub enum Three { A([u64; 3]), B(Vec<u64>), C(String) }
impl Make for Three { #[inline(never)] fn make(n: usize) -> Self { black_box(match n { 0 => Three::A([0; 3]), 1 => Three::B(vec![1]), _ => Three::C(String::from("a")) }) } }
macro_rules! many { ($($v:ident)*) => {
    /// 47 states in one tag byte, 72 bytes in total.
    pub enum Many { First([u8; 7], [u64; 8]), Text(String), $($v),* }
} }
many!(V02 V03 V04 V05 V06 V07 V08 V09 V10 V11 V12 V13 V14 V15 V16 V17 V18 V19 V20 V21 V22 V23 V24 V25 V26 V27 V28 V29 V30 V31 V32 V33 V34 V35 V36 V37 V38 V39 V40 V41 V42 V43 V44 V45 V46);
impl Make for Many { #[inline(never)] fn make(n: usize) -> Self { black_box(match n { 0 => Many::First([0; 7], [1; 8]), 1 => Many::Text(String::from("b")), _ => Many::V46 }) } }

#[inline(never)]
fn leaf<P: Send, C: Send, R: Make>(n: usize, stolen: bool, s: Split, p: P, c: C) -> R {
    black_box((&p, &c, s.left, s.min, stolen));
    R::make(n)
}
#[inline(never)]
fn fork<P: Send, C: Send, R: Make>(len: usize, mid: usize, s: Split, p: (P, P), c: (C, C)) -> (R, R) {
    let ((pa, pb), (ca, cb)) = (p, c);
    join_context(
        |x| leaf::<P, C, R>(mid, x.migrated(), s, pa, ca),
        |x| leaf::<P, C, R>(len - mid, x.migrated(), s, pb, cb),
    )
}
/// Two closures of N and M words without owners.
#[inline(never)]
fn words<const N: usize, const M: usize, R: Make>(a: [W; N], b: [W; M]) -> (R, R) {
    join(move || { black_box(&a); R::make(N) }, move || { black_box(&b); R::make(M) })
}
/// Runs a body with one borrowed argument inside the pool, so that the closure is one word.
macro_rules! install { ($name:ident, $r:ty, $make:expr) => {
    #[inline(never)]
    fn $name(pool: &ThreadPool, a: &[u64]) -> $r {
        #[inline(never)]
        fn body(a: &&[u64]) -> $r { let make: fn(&[u64]) -> $r = black_box($make); make(*a) }
        pool.install(|| body(&a))
    }
} }
/// The same with two or three borrowed arguments.
macro_rules! install_more { ($name:ident, $r:ty, $make:expr, $($x:ident)+) => {
    #[inline(never)]
    fn $name(pool: &ThreadPool, $($x: W),+) -> $r {
        #[inline(never)]
        fn body($($x: W),+) -> $r { let make: fn(u64) -> $r = black_box($make); make(0 $(+ *$x)+) }
        pool.install(move || body($($x),+))
    }
} }
pub enum Tagged { Plain([u64; 7]), Text(String, [u64; 4]) }
pub enum Six { Own(String, [u64; 17]), B(u64), C(u64), D(u64), E(u64), F(u64) }
install!(install_byte, u8, |a| a.len() as u8);
install!(install_two, Tagged, |a| if a.len() > 3 { Tagged::Plain([0; 7]) } else { Tagged::Text(String::new(), [0; 4]) });
install!(install_five, Six, |a| if a.len() > 3 { Six::Own(String::new(), [0; 17]) } else { Six::F(1) });
install!(install_one, Option<(String, [u64; 13])>, |a| (a.len() > 3).then(|| (String::new(), [0; 13])));
install!(install_own, (String, [u64; 8]), |_| (String::new(), [0; 8]));
install!(install_small, (String, u64), |_| (String::new(), 0));
install_more!(install_two_words, (String, u64), |n| (String::new(), n), a b);
install_more!(install_three_words, (String, [u64; 8]), |n| (String::new(), [n; 8]), a b c);

/// A borrowed slice zipped with an owning drain, like a zip of a slice producer and a vector drain producer.
pub struct Zipped<T: Send + 'static>(&'static [u64], Drain<T>);
fn zips<T: Send + 'static, R: Make>() {
    fn d<T: Send + 'static>() -> (Zipped<T>, Zipped<T>) {
        (Zipped(black_box(&[]), Drain(black_box(&mut []))), Zipped(black_box(&[]), Drain(black_box(&mut []))))
    }
    let w: W = black_box(&7);
    let s = black_box(Split { left: 4, min: 1 });
    macro_rules! go { ($($n:literal)*) => { $(black_box(fork::<_, _, R>(8, 4, s, d::<T>(), ([w; $n], [w; $n])));)* } }
    go!(0 1 2 3 4 5 6);
}
install!(install_opt_pair, (Option<String>, String), |a| ((a.len() > 3).then(String::new), String::new()));
install!(install_pair, (String, String), |_| (String::new(), String::new()));
install!(install_opt, Option<(String, String)>, |a| (a.len() > 3).then(|| (String::new(), String::new())));

fn drains<T: Send + 'static, R: Make>() {
    fn d<T: Send + 'static>() -> (Drain<T>, Drain<T>) { (Drain(black_box(&mut [])), Drain(black_box(&mut []))) }
    let w: W = black_box(&7);
    let s = black_box(Split { left: 4, min: 1 });
    macro_rules! go { ($($n:literal)*) => { $(black_box(fork::<_, _, R>(8, 4, s, d::<T>(), ([w; $n], [w; $n])));)* } }
    go!(0 1 2 3 4 5 6 7 8 9 10);
    black_box(fork::<_, _, R>(8, 4, s, d::<T>(), (([w; 6], w.count_ones() > 3), ([w; 6], w.count_zeros() > 3))));
    black_box(fork::<_, _, R>(8, 4, s, d::<T>(), (([w; 5], w.count_ones() > 3), ([w; 5], w.count_zeros() > 3))));
}
fn plains<R: Make>() {
    let w: W = black_box(&7);
    let s = black_box(Split { left: 4, min: 1 });
    macro_rules! go { ($($n:literal)*) => { $(black_box(fork::<_, _, R>(8, 4, s, (w, w), ([w; $n], [w; $n])));)* } }
    go!(0 1 2 3 4 5 6 7 8 9 10 11 12);
    black_box(fork::<_, _, R>(8, 4, s, (w, w), (([w; 4], w.count_ones() > 3), ([w; 4], w.count_zeros() > 3))));
    macro_rules! two { ($($n:literal $m:literal),*) => { $(black_box(words::<$n, $m, R>([w; $n], [w; $m]));)* } }
    two!(3 5, 4 4, 1 2, 7 7, 6 8, 9 10, 10 11, 1 1);
}
/// A 40-byte element that owns a B-tree map, as the collected rows of the node job.
pub struct Row(std::collections::BTreeMap<[u64; 2], [u64; 2]>, [u64; 2]);
/// Start, length and count of written rows, like rayon's CollectResult.
pub struct Rows(*mut Row, usize, usize);
unsafe impl Send for Rows {}
impl Drop for Rows { fn drop(&mut self) { unsafe { std::ptr::slice_from_raw_parts_mut(self.0, self.2).drop_in_place() } } }
impl Make for Rows { #[inline(never)] fn make(n: usize) -> Self { black_box(Rows(std::ptr::dangling_mut(), n, 0)) } }

#[inline(never)]
fn pair<const N: usize>(a: &[W; N]) -> (Rows, Rows) { black_box(a); (Rows::make(N), Rows::make(N + 1)) }
/// An install into a second pool from a worker of the first: the cross-registry job holds the pair.
#[inline(never)]
fn cross<const N: usize>(outer: &ThreadPool, inner: &ThreadPool, a: [W; N]) {
    outer.install(|| { black_box(inner.install(move || pair(&a))); })
}

fn main() {
    drains::<String, LinkedList<Vec<u64>>>();
    drains::<u64, LinkedList<Vec<u64>>>();
    drains::<[u8; 3], LinkedList<Vec<u64>>>();
    drains::<u64, Three>();
    drains::<u64, Many>();
    drains::<u64, Five>();
    plains::<LinkedList<Vec<u64>>>();
    plains::<Five>();
    plains::<Three>();
    plains::<Many>();
    plains::<()>();
    drains::<u64, ()>();
    drains::<String, ()>();
    plains::<bool>();
    drains::<u64, bool>();
    drains::<String, bool>();
    plains::<u64>();
    drains::<u64, u64>();
    drains::<String, u64>();
    plains::<Vec<u64>>();
    drains::<u64, Vec<u64>>();
    drains::<String, Vec<u64>>();
    plains::<(u64, u64)>();
    drains::<u64, (u64, u64)>();
    drains::<String, (u64, u64)>();
    plains::<Option<u64>>();
    drains::<u64, Option<u64>>();
    drains::<String, Option<u64>>();
    plains::<Written>();
    drains::<u64, Written>();
    drains::<String, Written>();
    let pool = ThreadPoolBuilder::new().build().unwrap();
    let a = black_box(vec![1u64; 4]);
    black_box((install_byte(&pool, &a), install_two(&pool, &a), install_five(&pool, &a), install_one(&pool, &a), install_own(&pool, &a), install_small(&pool, &a)));
    let w: W = black_box(&5);
    black_box((install_two_words(&pool, w, w), install_three_words(&pool, w, w, w)));
    black_box((install_opt_pair(&pool, &a), install_pair(&pool, &a), install_opt(&pool, &a)));
    zips::<u64, bool>();
    zips::<u64, ()>();
    zips::<u64, u64>();
    zips::<u32, bool>();
    let inner = ThreadPoolBuilder::new().build().unwrap();
    let w: W = black_box(&9);
    macro_rules! go { ($($n:literal)*) => { $(black_box(cross::<$n>(&pool, &inner, [w; $n]));)* } }
    go!(15);
}
