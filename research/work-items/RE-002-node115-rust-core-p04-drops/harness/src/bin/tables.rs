//! Drop glue of an async fn future that owns three db_router::Table values, for node #115 (0x2ac4e20, 0x2ca8240).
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

use std::sync::Arc;
pub use up::PersistentShardKvStore;
#[unsafe(no_mangle)]
pub extern "C" fn store_close(p: *mut PersistentShardKvStore) { black_box(p); }
#[derive(Clone, Copy)]
pub enum DbKind { A, B, C }
pub struct Table { pub prefix: Vec<u8>, pub db: Arc<PersistentShardKvStore>, pub kind: DbKind }
pub struct Tables3 { pub a: Table, pub b: Table, pub c: Table }
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum K3 { A, B, C }
#[repr(C)]
pub struct RI { pub k: K3, pub z: Unw<20, RIN> }
const RIN: usize = 17;
fn mk_ri() -> Option<RI> { black_box(Some(RI { k: K3::A, z: unw() })) }
// The future: Unresumed owns Option<Tables3> (+0x0, niche in the first prefix capacity) and a u64. Suspend0 (+0xfd2)
// holds the destructured tables (moved, three drop flags +0xfd5..+0xfd7), an Option<RI> (+0xf8, u32 tag 3 = None,
// RI glue stands for drop_in_place::<axum::routing::RouterInner<()>> 0x2ab04c0), a Vec<[u8; 16]> (+0x198), an Arc<()>
// with a drop flag (+0x1b0, +0xfd4), two saved bytes before the tag and one after, and the awaitee (+0x1b8, opaque
// stand-in for 0x2aab8c0). Table is the RE-008-node115-three-table-drop stand-in; the rest are layout stand-ins.
fn take(a: Table, _k: u64, b: Table, c: Table) -> Option<RI> { drop((a, b, c)); mk_ri() }
fn mk1() -> u64 { drop(Z::<9, 0>(0)); black_box(1) }
pub async fn holder(t: Option<Tables3>, n: u64) {
    black_box(n);
    let Some(t) = t else { return };
    let Tables3 { a: x, b: y, c: z } = t;
    let r = take(x, mk1(), y, z);
    let v: Vec<[u8; 16]> = black_box(Vec::new());
    let a: Arc<()> = black_box(Arc::new(()));
    let k: [u8; 2] = black_box(Default::default()); let k2: u8 = black_box(0);
    let l = leaf::<3, 449>();
    l.await;
    black_box((&r, &v, k, k2));
    drop(a);
}

fn glue<F, G: FnOnce(Option<Tables3>, u64) -> F>(_: G) -> usize { pin::<F>() }
#[inline(never)]
pub fn keep() -> usize { glue(holder) ^ pin::<Leaf<3, 449>>() ^ pin::<RI>() ^ pin::<Table>() ^ up::release_unit(Arc::new(())) }
fn main() { black_box(keep()); }
