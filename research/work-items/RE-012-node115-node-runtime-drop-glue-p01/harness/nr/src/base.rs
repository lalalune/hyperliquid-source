use crate::*;
/// Zero-sized field whose drop is an opaque call that may unwind.
pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K == 1) { panic!(); } black_box(&mut self.0); }
}
/// Zero-sized field whose drop is an opaque call that cannot unwind.
pub struct Y<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Y<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { black_box(ID + K); black_box(&mut self.0); }
}
macro_rules! many { ($t:ident, $i:tt) => { ($t<$i, 0>, $t<$i, 1>, $t<$i, 2>, $t<$i, 3>, $t<$i, 4>, $t<$i, 5>, $t<$i, 6>, $t<$i, 7>, $t<$i, 8>, $t<$i, 9>, $t<$i, 10>, $t<$i, 11>) } }
pub(crate) use many;
pub fn zs<const ID: usize>() -> many!(Z, ID) { (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)) }
/// Heavy compiler-generated drop glue (kept out of line), may unwind.
#[repr(C)]
pub struct Unw<const ID: usize, const N: usize> { z: many!(Z, ID), p: [u64; N] }
/// Heavy glue that cannot unwind.
#[repr(C)]
pub struct Nou<const ID: usize, const N: usize> { z: many!(Y, ID), p: [u64; N] }
/// Heavy glue with a spare niche in the first word.
#[repr(C)]
pub struct Nic<const ID: usize, const N: usize> { z: many!(Z, ID), v: Vec<()>, p: [u64; N] }
/// One-byte tag with 68 variants, heavy glue.
#[repr(C)]
pub struct E68<const ID: usize> { pub t: Tg<T68>, pub z0: Z<ID, 0>, pub z1: Z<ID, 1>, pub z2: Z<ID, 2>, pub z3: Z<ID, 3>, pub z4: Z<ID, 4>, pub z5: Z<ID, 5>, pub z6: Z<ID, 6>, pub z7: Z<ID, 7>, pub z8: Z<ID, 8>, pub z9: Z<ID, 9>, pub z10: Z<ID, 10>, pub z11: Z<ID, 11>, p: [u64; 5] }
#[repr(C)]
pub struct X418<const ID: usize> { pub t: Tg<T418>, pub z0: Z<ID, 0>, pub z1: Z<ID, 1>, pub z2: Z<ID, 2>, pub z3: Z<ID, 3>, pub z4: Z<ID, 4>, pub z5: Z<ID, 5>, pub z6: Z<ID, 6>, pub z7: Z<ID, 7>, pub z8: Z<ID, 8>, pub z9: Z<ID, 9>, pub z10: Z<ID, 10>, pub z11: Z<ID, 11>, pub p: [u64; 12] }
pub fn x418<const ID: usize>(t: T418) -> X418<ID> { X418 { t: Tg(t), z0: Z(0), z1: Z(0), z2: Z(0), z3: Z(0), z4: Z(0), z5: Z(0), z6: Z(0), z7: Z(0), z8: Z(0), z9: Z(0), z10: Z(0), z11: Z(0), p: [0; 12] } }
/// Four-byte optional tag with heavy glue; None has tag 0.
#[repr(C)]
pub struct T32<const ID: usize> { pub t: Tg<Option<u32>>, pub z0: Z<ID, 0>, pub z1: Z<ID, 1>, pub z2: Z<ID, 2>, pub z3: Z<ID, 3>, pub z4: Z<ID, 4>, pub z5: Z<ID, 5>, pub z6: Z<ID, 6>, pub z7: Z<ID, 7>, pub z8: Z<ID, 8>, pub z9: Z<ID, 9>, pub z10: Z<ID, 10>, pub z11: Z<ID, 11>, p: [u64; 5] }
/// Tag word with an opaque drop, so the glue uses the base pointer.
pub struct Tg<T>(pub T);
impl<T> Drop for Tg<T> { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!(); } black_box(&mut self.0); } }
pub fn unw<const ID: usize, const N: usize>() -> Unw<ID, N> { Unw { z: zs(), p: [0; N] } }
pub enum Jre { Cancelled, Panic(Box<dyn Any + Send>) }
#[repr(C)]
pub struct Je { id: NonZeroU64, repr: Jre }
/// tokio task stage
#[repr(C)]
pub enum Stage<F, R> { Running(F), Finished(Result<R, Je>), Consumed }
pub enum Dq<D, M> { D(VecDeque<D>), M(BTreeMap<u64, M>) }
pub enum O3<T> { S(T), N1, N2 }

pub enum Dq2<D, M> { M(BTreeMap<u64, M>), D(VecDeque<D>) }

/// Opaque future owning D, output T.
pub struct Leaf<D, T = ()>(pub D, pub std::marker::PhantomData<fn() -> T>);
impl<D, T> std::future::Future for Leaf<D, T> {
    type Output = T;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<T> {
        match black_box(None::<T>) { Some(v) => std::task::Poll::Ready(v), None => std::task::Poll::Pending }
    }
}
pub fn leaf<const ID: usize, const N: usize, T>() -> Leaf<Unw<ID, N>, T> { Leaf(unw(), std::marker::PhantomData) }
pub fn leafd<D, T>(d: D) -> Leaf<D, T> { Leaf(d, std::marker::PhantomData) }
/// Keep the drop glue of the future returned by an async fn.
pub fn pf<A, F>(_: fn(A) -> F) -> usize { pin::<F>() }
pub fn pf2<A, B, F>(_: fn(A, B) -> F) -> usize { pin::<F>() }
pub fn pf3<A, B, C, F>(_: fn(A, B, C) -> F) -> usize { pin::<F>() }
