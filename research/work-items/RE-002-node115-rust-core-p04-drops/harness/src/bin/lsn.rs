//! Drop glue of the boxed connection-listener future of node/src/connections.rs (node #115 0x2a9e0f0 and its twin
//! 0x2a9fca0, first slots of the Box<dyn Future> vtables 0x64478f0 / 0x64478d0, size 0x340, align 8; the polls are
//! 0x2ad5980 / 0x2ad6560, panic location node/src/connections.rs:192). Layout stand-in types; never polled.
//!
//! Observed in node #115: an async move block (its captures stay in place in the suspended state). Unresumed drops
//! Arc @0xc8, Option<(Arc, Arc)> @0xd8, Arc @0xd0, an enum @0x28 (glue 0x2ab1370, u8 tag, variant 0 holds two Arcs
//! and two values), the listener @0 (tokio PollEvented: PollEvented::drop 0x26eace0, close fd @0x18, Registration glue
//! 0x2abbe70) and four Arcs @0xa0 (glue 0x2a96c30, tail call). State 3 drops the accept future @0x198 (0x2a9dcd0,
//! which stores the listener address and reads a u32 at listener+0x20), the per-connection context @0xe8 (0x2ac7770 /
//! 0x2a94d30: the only difference between the twins) and then the same three captures. Copy captures: a bool @0x338
//! (passed to the accept future) and a four-valued enum @0x339 (4 = None when the Option is empty); state byte @0x33a.
//! The order follows rustc 1.95's field sort: within an alignment group, larger niches first (the scheduler Handle
//! tag widens to a word), equal niches by niche offset, then capture order; drop order is capture order.
//! The payload types, the context and the accept future are stand-ins with the same sizes, niches and drop shapes.
#![allow(dead_code)]
use std::hint::black_box;
use std::sync::Arc;
use tokio::net::TcpListener;
use up::PersistentShardKvStore;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub extern "C" fn store_close(p: *mut PersistentShardKvStore) { black_box(p); }

pub struct Z<const ID: usize, const K: usize>(pub u8);
impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
    #[inline(never)]
    fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
}
#[repr(C)]
pub struct Unw<const ID: usize, const N: usize> { z: (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>), p: [u64; N] }
pub fn unw<const ID: usize, const N: usize>() -> Unw<ID, N> { Unw { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; N] } }
// Four Arcs and a bool (the four-Arc capture @0xa0, glue 0x2a96c30; its tail byte gives it a larger niche than an Arc).
pub struct Y { p: Arc<up::Gr>, q: Arc<PersistentShardKvStore>, r: Arc<()>, s: Arc<up::A>, w: bool }
// The enum capture @0x28 (0x78 bytes, u8 tag, data in variant 0).
pub enum X { P(u8, Unw<2, 12>), Q }
#[derive(Clone, Copy)]
pub enum C { K0, K1, K2, K3 }
// The listener capture: a TcpListener and a u32 read by the accept future.
pub struct L { pub inner: TcpListener, pub n: u32 }
// The per-connection context @0xe8 (0xb0 bytes) built from the three Arc captures and the enum capture; generic per twin.
pub struct Hd<const ID: usize> { u: Unw<ID, 15>, a: Arc<up::A>, o: Option<(Arc<up::B>, Arc<up::C>)>, c: C, b: Arc<PersistentShardKvStore> }

// The accept future @0x198 (0x1a0 bytes).
pub struct Acc<'a>(pub &'a L, pub u64, pub Unw<3, 48>);
impl<'a> std::future::Future for Acc<'a> {
    type Output = u64;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<u64> {
        if black_box(false) { std::task::Poll::Ready(0) } else { std::task::Poll::Pending }
    }
}
fn accept(l: &L, f: bool) -> Acc<'_> { Acc(l, black_box(f as u64), unw()) }

pub fn serve<const ID: usize>(y: Y, listener: L, x: X, b: Arc<PersistentShardKvStore>, o: Option<(Arc<up::B>, Arc<up::C>)>, a: Arc<up::A>, c: C, f: bool) -> impl std::future::Future<Output = ()> {
    async move {
        let z = Hd::<ID> { a, o, c, b, u: unw() };
        loop {
            black_box(&x);
            let s = accept(&listener, f).await;
            black_box((&x, &y, &z, s));
            if black_box(false) { break; }
        }
    }
}
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
fn glue<F, G: FnOnce(Y, L, X, Arc<PersistentShardKvStore>, Option<(Arc<up::B>, Arc<up::C>)>, Arc<up::A>, C, bool) -> F>(_: G) -> usize { pin::<F>() }
#[inline(never)]
pub fn keep() -> usize { glue(serve::<5>) ^ glue(serve::<6>) }
fn main() { black_box(keep()); }
