//! Rebuild of node 115 drop glue 0x5a5c2e0: the future of an async move block that captures a
//! four-Arc value S, three NonNull words, an Arc and a (Sender, Arc) pair P, and awaits an inner
//! future (0xf8 bytes) whose drop glue stays out of line. The inner body only sizes that awaitee.
use std::hint::black_box;
use std::sync::Arc;
use std::ptr::NonNull;
use tokio::sync::mpsc;
use future_drop_up::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct I { pub a: Arc<A>, pub b: Arc<B> }
pub struct S { pub i: I, pub c: Arc<C>, pub d: Arc<D> }
pub struct P { pub tx: mpsc::UnboundedSender<M>, pub y: Arc<Y> }
#[inline(never)] fn mks(a: Arc<A>, b: Arc<B>, c: Arc<C>, d: Arc<D>) -> S { S { i: I { a, b }, c, d } }
#[inline(never)] fn eat(s: S) -> usize { let r = black_box(&s) as *const S as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] fn eatp(s: P) -> usize { let r = black_box(&s) as *const P as usize; if black_box(r) == 7 { panic!("y") } r }
async fn inner(n: u64, s: &S, z: &Arc<Z>, p: &P) -> usize {
    let v = vec!(NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n))));
    tokio::task::yield_now().await;
    let t = format!("{n}");
    tokio::time::sleep(std::time::Duration::from_millis(n)).await;
    tokio::task::yield_now().await;
    let u = Arc::new(format!("{n}{n}"));
    let pad = [n; 1];
    tokio::time::sleep(std::time::Duration::from_millis(n + 1)).await;
    black_box((&v, &t, &u, &pad, s as *const S, z.v.len(), p as *const P)).5
}
#[cfg(not(feature = "asyncfn"))]
#[inline(never)]
pub fn outer(s: S, x: (NonNull<u64>, NonNull<u64>, NonNull<u64>), z: Arc<Z>, p: P) -> impl std::future::Future<Output = usize> {
    async move {
        let sr = &s;
        let x0 = unsafe { *x.0.as_ptr() };
        let k = [x0; 8];
        let r = inner(unsafe { *x.1.as_ptr() }, sr, &z, &p).await;
        r + black_box(&k)[unsafe { *x.2.as_ptr() } as usize & 7] as usize
    }
}
// Control (feature asyncfn): the same body as an async fn, which moves its arguments into saved locals.
#[cfg(feature = "asyncfn")]
pub async fn outer(s: S, x: (NonNull<u64>, NonNull<u64>, NonNull<u64>), z: Arc<Z>, p: P) -> usize {
    let sr = &s;
    let x0 = unsafe { *x.0.as_ptr() };
    let k = [x0; 8];
    let r = inner(unsafe { *x.1.as_ptr() }, sr, &z, &p).await;
    r + black_box(&k)[unsafe { *x.2.as_ptr() } as usize & 7] as usize
}
fn main() {
    let n = black_box(std::env::args().count() as u64);
    let (tx, mut rx) = chan();
    let mk = || mks(Arc::new(A { v: vec![n], pad: [n; 100] }), Arc::new(B { v: vec![], pad: [n; 100] }), Arc::new(C { s: String::new(), t: String::new() }), Arc::new(D { s: vec![], pad: [n; 20] }));
    let mp = || P { tx: tx.clone(), y: Arc::new(Y { v: n.into() }) };
    black_box(eat(mk())); black_box(eatp(mp()));
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    black_box(rt.block_on(outer(mk(), (NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n)))), Arc::new(Z { v: vec![] }), mp())));
    let f = outer(mk(), (NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n))), NonNull::from(Box::leak(Box::new(n)))), Arc::new(Z { v: vec![] }), mp());
    black_box(std::mem::size_of_val(&f));
    drop(black_box(f));
    black_box(ka(Arc::new(A { v: vec![n], pad: [n; 100] })) + kb(Arc::new(B { v: vec![], pad: [n; 100] })) + kc(Arc::new(C { s: String::new(), t: String::new() })) + kd(Arc::new(D { s: vec![], pad: [n; 20] })) + ky(Arc::new(Y { v: 0.into() })) + kz(Arc::new(Z { v: vec![] })));
    drop(tx);
    black_box(rx.try_recv().is_ok());
}
