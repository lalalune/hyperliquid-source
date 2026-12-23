//! Parallel bridges of rayon over producers and consumers of several sizes and result types.
use rayon::iter::plumbing::{bridge_producer_consumer, Consumer, Folder, Producer, Reducer};
mod iters;
mod rows;
use rows::*;
use std::{collections::LinkedList, hint::black_box, marker::PhantomData, ops::Range};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

/// Captured values that a bridge carries through each fork.
trait Words: Copy + Send {
    fn make(at: &u64) -> Self;
    /// Called with a reference to the argument itself.
    fn touch(&self) {}
}
impl Words for () {
    fn make(_: &u64) {}
}
impl Words for u64 {
    fn make(at: &u64) -> u64 { *at }
}
impl Words for (u64, u64) {
    fn make(at: &u64) -> Self { (*at, *at) }
}
impl<const N: usize> Words for [u64; N] {
    fn make(at: &u64) -> Self { [*at; N] }
}

/// Two halves and a word: passed as one 16-byte integer.
#[derive(Clone, Copy)]
struct Halves(#[allow(dead_code)] u32, #[allow(dead_code)] u32, #[allow(dead_code)] u64);
impl Words for Halves {
    fn make(at: &u64) -> Self { Self(*at as u32, 2, *at) }
}
/// Words whose address escapes, so that the callee may change them.
#[derive(Clone, Copy)]
struct Open<const N: usize>(#[allow(dead_code)] [u64; N]);
impl<const N: usize> Words for Open<N> {
    fn make(at: &u64) -> Self { Self([*at; N]) }
    fn touch(&self) { black_box(self); }
}

struct Input<P>(P);
impl<P: Words> Producer for Input<P> {
    type Item = usize;
    type IntoIter = Range<usize>;
    #[inline(never)]
    fn into_iter(self) -> Range<usize> {
        black_box(self.0);
        black_box(0..4)
    }
    fn min_len(&self) -> usize {
        self.0.touch();
        1
    }
    #[inline(never)]
    fn split_at(self, at: usize) -> (Self, Self) {
        black_box(at);
        (Self(black_box(self.0)), Self(black_box(self.0)))
    }
}

/// What a bridge returns.
trait Output: Send + Sized {
    fn make(n: usize) -> Self;
}
struct Sink<C, R>(C, PhantomData<fn() -> R>);
struct Join;
impl<R: Output> Reducer<R> for Join {
    #[inline(never)]
    fn reduce(self, a: R, b: R) -> R {
        black_box((&a, &b));
        drop(b);
        a
    }
}
impl<C: Words, R: Output> Consumer<usize> for Sink<C, R> {
    type Folder = Fold<C, R>;
    type Reducer = Join;
    type Result = R;
    #[inline(never)]
    fn split_at(self, at: usize) -> (Self, Self, Join) {
        black_box(at);
        (Self(black_box(self.0), PhantomData), Self(black_box(self.0), PhantomData), Join)
    }
    #[inline(never)]
    fn into_folder(self) -> Fold<C, R> { Fold(self.0, 0, PhantomData) }
    fn full(&self) -> bool {
        self.0.touch();
        false
    }
}
struct Fold<C, R>(C, usize, PhantomData<fn() -> R>);
impl<C: Words, R: Output> Folder<usize> for Fold<C, R> {
    type Result = R;
    fn consume(mut self, n: usize) -> Self { self.1 ^= n; self }
    #[inline(never)]
    fn complete(self) -> R {
        black_box(self.0);
        R::make(self.1)
    }
    fn full(&self) -> bool { false }
}

impl Output for () { fn make(_: usize) {} }
impl Output for u64 { fn make(n: usize) -> u64 { n as u64 } }
impl Output for bool { fn make(n: usize) -> bool { n > 3 } }
impl<T: Send + Default> Output for LinkedList<Vec<T>> {
    fn make(n: usize) -> Self { LinkedList::from([(0..n).map(|_| T::default()).collect()]) }
}
impl<T: Send + Default> Output for Vec<T> {
    fn make(n: usize) -> Self { (0..n).map(|_| T::default()).collect() }
}
/// Initialised part of a buffer, as rayon's collect keeps it.
struct Filled<T>(*mut T, usize, usize);
unsafe impl<T: Send> Send for Filled<T> {}
impl<T> Drop for Filled<T> {
    fn drop(&mut self) { unsafe { std::ptr::slice_from_raw_parts_mut(self.0, self.2).drop_in_place() } }
}
impl<T: Send + Default> Output for Filled<T> {
    #[inline(never)]
    fn make(n: usize) -> Self { black_box(Filled(Box::into_raw(Box::default()), n, 1)) }
}

#[inline(never)]
fn run<P: Words, C: Words, R: Output>(at: &u64) {
    drop(black_box(bridge_producer_consumer(black_box(9), Input(P::make(at)), Sink::<C, R>(C::make(at), PhantomData))));
}
fn consumers<P: Words, R: Output>(at: &u64) {
    run::<P, (), R>(at);
    run::<P, u64, R>(at);
    run::<P, (u64, u64), R>(at);
    run::<P, [u64; 3], R>(at);
    run::<P, Open<3>, R>(at);
    run::<P, Open<4>, R>(at);
}
fn bridges<R: Output>(at: &u64) {
    consumers::<(u64, u64), R>(at);
    consumers::<Halves, R>(at);
    consumers::<[u64; 3], R>(at);
    consumers::<Open<3>, R>(at);
    consumers::<Open<4>, R>(at);
}
fn main() {
    let at = black_box(&5);
    macro_rules! go { ($($r:ty),* $(,)?) => { $(bridges::<$r>(at);)* } }
    go!((), u64, bool,
        LinkedList<Vec<Small>>, LinkedList<Vec<Row<1>>>, LinkedList<Vec<Row<2>>>, LinkedList<Vec<Row<3>>>, LinkedList<Vec<Row<4>>>, LinkedList<Vec<Row<5>>>, LinkedList<Vec<Row<7>>>,
        LinkedList<Vec<User>>, LinkedList<Vec<Tagged>>,
        LinkedList<Vec<Row<258>>>, LinkedList<Vec<String>>, LinkedList<Vec<Keyed<3, 6, 0>>>, LinkedList<Vec<Keyed<3, 9, 0>>>, LinkedList<Vec<Keyed<3, 9, 7>>>, LinkedList<Vec<Maybe<3, 2, 2>>>,
        Filled<String>, Filled<Vec<Vec<Row<3>>>>, Filled<Mapped>, Filled<Failed>, Vec<Row<1>>, Vec<String>);
    iters::all(&iters::Env(black_box(4), "e".into()));
    iters::more(&iters::Env(black_box(4), "e".into()));
    iters::most(&iters::Env(black_box(4), "e".into()));
}
