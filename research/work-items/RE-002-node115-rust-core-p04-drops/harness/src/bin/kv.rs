//! Drop glue of an async fn future owning a key/value list (layout stand-ins), project-authored, MIT.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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


// 0x2abfeb0: drop glue of a node-runtime async fn future polled from node/src/evm_kvs.rs (0x2ae27c0, 0x2abfa20).
// Observed: state byte +0x3a0; state 0 drops the argument Option<Vec<(Box<[u8]>, Box<[u8]>)>> at +0; state 3 drops
// the awaited future M (+0x38, state +0x398): when M is suspended it drops its inner future N (+0x98, state +0x380,
// owning W with out-of-line glue 0x2ac5520) and its String (+0x58); then the moved argument at +0x20 (unwind path:
// out-of-line Option<Vec<..>> glue 0x2ab1ac0). Types are layout stand-ins: the Copy locals have the sizes of the real
// ones, W is a Leaf of the size of the real 0x2e8-byte future, and pin! in m places the 16 bytes after N as #115 has them.
type KV = Option<Vec<(Box<[u8]>, Box<[u8]>)>>;
async fn n() { leaf::<11, 91>().await; }
async fn m() {
    let a: [u64; 4] = black_box([0; 4]);
    let s = String::from(black_box("k"));
    let b: [u64; 5] = black_box([0; 5]);
    let f = std::pin::pin!(n());
    let q: u64 = black_box(0);
    f.await;
    black_box((a, b, &s, q));
}
pub async fn outer(kvs: KV, x: u64) {
    black_box(x);
    m().await;
    black_box(&kvs);
}
fn glue<F, G: FnOnce(KV, u64) -> F>(_: G) -> usize { pin::<F>() }
#[inline(never)]
pub fn keep() -> usize { glue(outer) ^ pin::<KV>() ^ pin::<Leaf<11, 91>>() }
fn main() { black_box(keep()); }
