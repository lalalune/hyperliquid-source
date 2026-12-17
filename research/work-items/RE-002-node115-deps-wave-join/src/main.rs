//! Recursive fork-join over slices with captures and results of several sizes.
use rayon_core::{current_num_threads, join_context};
use std::{collections::LinkedList, hint::black_box, marker::PhantomData};
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

/// Input half that can be cut in two.
trait Input: Send + Sized {
    fn cut(self, at: usize) -> (Self, Self);
}
impl<T: Sync> Input for &[T] {
    fn cut(self, at: usize) -> (Self, Self) { self.split_at(at) }
}
#[derive(Clone, Copy)]
struct Counted<'a, T>(&'a [T], usize);
impl<T: Sync> Input for Counted<'_, T> {
    fn cut(self, at: usize) -> (Self, Self) {
        let (a, b) = self.0.split_at(at);
        (Self(a, self.1), Self(b, self.1 + at))
    }
}
impl Input for std::ops::Range<usize> {
    fn cut(self, at: usize) -> (Self, Self) { (self.start..self.start + at, self.start + at..self.end) }
}
struct Zip<A, B>(A, B);
impl<A: Input, B: Input> Input for Zip<A, B> {
    fn cut(self, at: usize) -> (Self, Self) {
        let ((a, b), (c, d)) = (self.0.cut(at), self.1.cut(at));
        (Zip(a, c), Zip(b, d))
    }
}

/// Output side: shared references plus a way to make and join results.
trait Output: Send + Sized {
    type Item: Send;
    fn cut(self, at: usize) -> (Self, Self);
    fn run<I: Input>(self, input: I) -> Self::Item;
    fn merge(a: Self::Item, b: Self::Item) -> Self::Item;
}
struct Refs<'a, R, const N: usize>([&'a u64; N], PhantomData<fn() -> R>);
trait Merge: Send + Sized {
    fn make(n: u64) -> Self;
    fn merge(self, other: Self) -> Self;
}
impl Merge for () { fn make(_: u64) {} fn merge(self, _: ()) {} }
impl Merge for u64 { fn make(n: u64) -> u64 { n } fn merge(self, o: u64) -> u64 { self + o } }
impl Merge for bool { fn make(n: u64) -> bool { n > 3 } fn merge(self, o: bool) -> bool { self | o } }
impl Merge for (u64, u64) { fn make(n: u64) -> Self { (n, n) } fn merge(self, o: Self) -> Self { (self.0 + o.0, self.1 + o.1) } }
impl Merge for [u64; 4] { fn make(n: u64) -> Self { [n; 4] } fn merge(self, o: Self) -> Self { if self[0] > o[0] { self } else { o } } }
impl<T: Send + Default> Merge for LinkedList<Vec<T>> {
    fn make(n: u64) -> Self { LinkedList::from([(0..n).map(|_| T::default()).collect()]) }
    fn merge(mut self, mut o: Self) -> Self { self.append(&mut o); self }
}
impl<T: Send + Default> Merge for Vec<T> {
    fn make(n: u64) -> Self { (0..n).map(|_| T::default()).collect() }
    fn merge(mut self, mut o: Self) -> Self { self.append(&mut o); self }
}
impl<T: Send + Default> Merge for Option<Box<T>> {
    fn make(n: u64) -> Self { (n > 1).then(Box::default) }
    fn merge(self, o: Self) -> Self { self.or(o) }
}
impl<T: Send + Default> Merge for Result<Vec<T>, String> {
    fn make(n: u64) -> Self { if n > 9 { Ok(Vec::make(n)) } else { Err(n.to_string()) } }
    fn merge(self, o: Self) -> Self { Ok(self?.merge(o?)) }
}
impl<A: Merge, B: Merge> Merge for (A, B) where A: NotNumber {
    fn make(n: u64) -> Self { (A::make(n), B::make(n)) }
    fn merge(self, o: Self) -> Self { (self.0.merge(o.0), self.1.merge(o.1)) }
}
trait NotNumber {}
impl<T> NotNumber for LinkedList<T> {}
impl<T> NotNumber for Vec<T> {}

impl<R: Merge, const N: usize> Output for Refs<'_, R, N> {
    type Item = R;
    fn cut(self, _: usize) -> (Self, Self) { (Refs(self.0, PhantomData), self) }
    #[inline(never)]
    fn run<I: Input>(self, input: I) -> R {
        black_box(&input);
        R::make(self.0.iter().copied().sum())
    }
    fn merge(a: R, b: R) -> R { a.merge(b) }
}
/// Writes into an uninitialised tail and owns what it has written.
struct Sink<'a, T, const N: usize>(*mut T, usize, [&'a u64; N]);
struct Filled<T>(*mut T, usize, usize);
unsafe impl<T: Send, const N: usize> Send for Sink<'_, T, N> {}
unsafe impl<T: Send> Send for Filled<T> {}
impl<T> Drop for Filled<T> {
    fn drop(&mut self) { unsafe { std::ptr::slice_from_raw_parts_mut(self.0, self.2).drop_in_place() } }
}
impl<T: Send + Default, const N: usize> Output for Sink<'_, T, N> {
    type Item = Filled<T>;
    fn cut(self, at: usize) -> (Self, Self) {
        assert!(at <= self.1);
        (Sink(self.0, at, self.2), Sink(unsafe { self.0.add(at) }, self.1 - at, self.2))
    }
    #[inline(never)]
    fn run<I: Input>(self, input: I) -> Filled<T> {
        black_box((&input, &self.2));
        let mut out = Filled(self.0, self.1, 0);
        while out.2 < self.1 {
            unsafe { self.0.add(out.2).write(T::default()) };
            out.2 += 1;
        }
        out
    }
    fn merge(mut a: Filled<T>, b: Filled<T>) -> Filled<T> {
        if unsafe { a.0.add(a.2) } == b.0 {
            a.1 += b.1;
            a.2 += b.2;
            std::mem::forget(b);
        }
        a
    }
}

#[derive(Clone, Copy)]
struct Split { left: usize, min: usize }
impl Split {
    fn again(&mut self, len: usize, stolen: bool) -> bool {
        if len / 2 < self.min { return false; }
        if stolen {
            self.left = current_num_threads().max(self.left / 2);
            true
        } else if self.left > 0 {
            self.left /= 2;
            true
        } else { false }
    }
}
fn helper<I: Input, O: Output>(len: usize, stolen: bool, mut split: Split, input: I, output: O) -> O::Item {
    if split.again(len, stolen) {
        let mid = len / 2;
        let (ia, ib) = input.cut(mid);
        let (oa, ob) = output.cut(mid);
        let (a, b) = join_context(
            |c| helper(mid, c.migrated(), split, ia, oa),
            |c| helper(len - mid, c.migrated(), split, ib, ob),
        );
        O::merge(a, b)
    } else {
        output.run(input)
    }
}
#[inline(never)]
fn start<I: Input, O: Output>(len: usize, input: I, output: O) -> O::Item {
    helper(len, false, Split { left: current_num_threads(), min: 1 }, input, output)
}
fn inputs<O: Output>(data: &[u64], output: impl Fn() -> O) {
    let n = data.len();
    drop(black_box(start(n, data, output())));
    drop(black_box(start(n, Counted(data, 0), output())));
    drop(black_box(start(n, 0..n, output())));
    drop(black_box(start(n, Zip(data, data), output())));
    drop(black_box(start(n, Zip(data, Counted(data, 0)), output())));
}
fn results<const N: usize>(data: &[u64]) {
    let refs = [&data[0]; N];
    macro_rules! go { ($($r:ty),* $(,)?) => { $(inputs(data, || Refs::<$r, N>(refs, PhantomData));)* } }
    go!((), u64, bool, (u64, u64), [u64; 4], LinkedList<Vec<u64>>, LinkedList<Vec<[u64; 4]>>, LinkedList<Vec<[u64; 2]>>, LinkedList<Vec<[u64; 3]>>, LinkedList<Vec<String>>, Vec<u64>, Vec<String>, Option<Box<u64>>,
        Result<Vec<u64>, String>, (LinkedList<Vec<u64>>, LinkedList<Vec<u64>>), (Vec<u64>, Vec<String>));
    macro_rules! fill { ($($t:ty),*) => { $({
        let mut room: Vec<$t> = Vec::with_capacity(data.len());
        let at = room.as_mut_ptr();
        inputs(data, || Sink::<$t, N>(at, data.len(), refs));
    })* } }
    fill!(u64, String, [u64; 3], [u64; 4], Vec<u64>);
}
fn main() {
    let data = black_box(vec![1u64; 64]);
    results::<0>(&data);
    results::<1>(&data);
    results::<2>(&data);
    results::<3>(&data);
    results::<4>(&data);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_result_kind_covers_the_input() {
        let data = vec![1u64; 64];
        let list = start(64, &data[..], Refs::<LinkedList<Vec<u64>>, 1>([&2], PhantomData));
        assert!(list.iter().all(|v| v.len() == 2) && !list.is_empty());
        let mut room: Vec<String> = Vec::with_capacity(64);
        let full = start(64, 0..64, Sink::<String, 0>(room.as_mut_ptr(), 64, []));
        assert_eq!((full.1, full.2), (64, 64));
    }
}
