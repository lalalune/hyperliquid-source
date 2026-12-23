//! Drop glue of a nested async fn future for node #115 (layout stand-in types; see the comment on outer).
#![allow(dead_code)]
use std::hint::black_box;
pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
#[repr(C)]
pub struct Unw<const ID: usize, const N: usize> { z: (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>), p: [u64; N] }
pub struct Leaf<const ID: usize, const N: usize>(pub Unw<ID, N>);
impl<const ID: usize, const N: usize> std::future::Future for Leaf<ID, N> {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    }
}
pub fn unw<const ID: usize, const N: usize>() -> Unw<ID, N> { Unw { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; N] } }
pub fn leaf<const ID: usize, const N: usize>() -> Leaf<ID, N> { Leaf(unw()) }
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }

// 0x2ac4d80: drop glue of a node-runtime async fn future (#115 has one caller, 0x2adcda1), three levels deep:
// outer (state +0x1d, two drop flags +0x1b/+0x1c, 0x1b bytes of Copy upvars) awaits middle (+0x38; state +0xf98),
// then a second future (+0x28) after two flagged locals. middle owns X (out-of-line glue 0x2ac0500) and awaits
// inner (+0x520; state +0xf92), which owns X then awaits Y (+0xa20, out-of-line glue 0x2a991a0) under one drop
// flag (+0xf91) with nine saved bytes. All types are layout stand-ins: the real future types are not recovered.
type X = Unw<1, 155>;
const YL: usize = 20;
async fn await_y(k: [u64; YL]) { black_box(k); leaf::<2, 150>().await; }
async fn inner(a: X, e: [u64; 3]) { drop(a); let c = await_y(black_box([e[0]; YL])); let k: [u8; 9] = black_box([0; 9]); drop(Z::<6, 0>(0)); c.await; black_box(k); }
async fn middle(a: X) { inner(a, black_box([0; 3])).await; }
pub async fn outer(u: [u64; 3], b: [u8; 3]) {
    black_box((u, b));
    { let s: [u64; 3] = black_box([0; 3]); middle(unw()).await; black_box(s); }
    { let y: u64 = black_box(0); let l = leaf::<3, 4>(); let q = Z::<5, 0>(0); drop(Z::<8, 0>(0)); drop(q); l.await; black_box(y); }
}
fn glue<F, G: FnOnce([u64; 3], [u8; 3]) -> F>(_: G) -> usize { pin::<F>() }
fn glue1<F, G: FnOnce([u64; YL]) -> F>(_: G) -> usize { pin::<F>() }
#[inline(never)]
pub fn keep() -> usize { glue1(await_y) ^ glue(outer) ^ pin::<X>() ^ pin::<Leaf<3, 4>>() }
fn main() { black_box(keep()); }
