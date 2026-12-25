//! RE-012 node-runtime-p01 probes for node #115. One module per probe; codegen-units = 256 keeps each
//! module in its own codegen unit. Types are layout stand-ins unless a probe says otherwise.
#![allow(dead_code)]

/// 0x2c8eb50 / 0x562a3a0: unwind glue of the guard that `<[Vec<T>; N] as Clone>::clone` keeps while
/// it clones element by element. T is a 16-byte, 8-aligned Copy value; N = 3 as in caller 0x2ceb900.
pub mod g94 {
    #[derive(Clone)]
    pub struct S { pub a: [Vec<[u64; 2]>; 3], pub b: u8 }
    #[inline(never)]
    pub fn clone_s(s: &S) -> S { s.clone() }
}

/// 0x2ca1b80: drop glue of an async fn state machine (state byte at +0x71; called four times from
/// 0x2cde430). Layout stand-in: upvars Option<String> (+0), 48 Copy bytes, bool (+0x70); a saved
/// Option<String> with a drop flag (+0x48, flag +0x73); a nested async fn future (+0x78, its own state at
/// +0xd0) that owns the conditionally moved Option<String> (flag +0x74). The awaited leaf futures are
/// opaque stand-ins for the three out-of-line glues 0x2c901a0, 0x2ca1ca0 and 0x2ca3ab0.
pub mod a280 {
    use std::hint::black_box;
    /// Field whose drop is an opaque call that may unwind.
    pub struct Z<const ID: usize, const K: usize>(pub u8);
    impl<const ID: usize, const K: usize> Drop for Z<ID, K> {
        #[inline(never)]
        fn drop(&mut self) { if black_box(ID + K) == 1 { panic!(); } black_box(&mut self.0); }
    }
    /// Value with heavy, out-of-line drop glue.
    #[repr(C)]
    pub struct Unw<const ID: usize, const N: usize> { z: (Z<ID, 0>, Z<ID, 1>, Z<ID, 2>, Z<ID, 3>, Z<ID, 4>, Z<ID, 5>, Z<ID, 6>, Z<ID, 7>, Z<ID, 8>, Z<ID, 9>, Z<ID, 10>, Z<ID, 11>), p: [u64; N] }
    /// Opaque future owning an Unw.
    pub struct Leaf<const ID: usize, const N: usize>(pub Unw<ID, N>);
    impl<const ID: usize, const N: usize> std::future::Future for Leaf<ID, N> {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
            if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        }
    }
    pub fn leaf<const ID: usize, const N: usize>() -> Leaf<ID, N> { Leaf(Unw { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; N] }) }
    pub fn unw<const ID: usize, const N: usize>() -> Unw<ID, N> { Unw { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; N] } }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    async fn inner(l: (std::alloc::Layout, u64), s: Option<String>, m: [u64; 5]) {
        black_box(s);
        black_box(l);
        black_box(m);
        leaf::<281, 4>().await;
        leaf::<282, 4>().await;
    }
    pub async fn outer(a: Option<String>, x: [u64; 6], z: bool) {
        let mut b: Option<String> = a;
        black_box(x);
        black_box(z);
        let y: [u64; 2] = black_box([0; 2]);
        if black_box(false) { drop(b); }
        leaf::<280, 6>().await;
        if black_box(false) { b = None; }
        let c: Option<String> = black_box(None);
        if black_box(true) { inner(black_box((std::alloc::Layout::new::<u8>(), 0)), c, black_box([0; 5])).await; }
        black_box(&y);
        black_box(z);
    }
    fn glue<F>(_: fn(Option<String>, [u64; 6], bool) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(outer) ^ pin::<Unw<280, 6>>() ^ pin::<Unw<281, 4>>() ^ pin::<Unw<282, 4>>() }
}

pub mod b280 {
    use std::hint::black_box;
    use super::a280::{leaf, Leaf, Z};
    #[repr(C)]
    pub struct Stream { z: (Z<300, 0>, Z<300, 1>, Z<300, 2>, Z<300, 3>, Z<300, 4>, Z<300, 5>, Z<300, 6>, Z<300, 7>, Z<300, 8>, Z<300, 9>, Z<300, 10>, Z<300, 11>), l: std::alloc::Layout, p: [u64; 15] }
    #[repr(C)]
    pub struct W { z: (Z<301, 0>, Z<301, 1>, Z<301, 2>, Z<301, 3>, Z<301, 4>, Z<301, 5>, Z<301, 6>, Z<301, 7>, Z<301, 8>, Z<301, 9>, Z<301, 10>, Z<301, 11>), p: [u64; 4] }
    pub enum X { V(Vec<[u64; 12]>, Z<302, 0>, Z<302, 1>, Z<302, 2>, Z<302, 3>, Z<302, 4>, Z<302, 5>, Z<302, 6>, Z<302, 7>, Z<302, 8>, Z<302, 9>, Z<302, 10>, Z<302, 11>, [u64; 2]), W(W) }
    pub enum E { A(Vec<[u64; 9]>, Vec<[u64; 9]>), B(X), C(Box<[u64; 0x306]>) }
    async fn inner(s: Stream, st: String, e: E) {
        black_box(s);
        black_box(st);
        black_box(e);
        leaf::<303, 191>().await;
        leaf::<304, 191>().await;
        leaf::<305, 191>().await;
    }
    pub enum C { A(String, E), N1, N2 }
    pub fn outer(c: C, s: Stream, b1: bool, b2: bool, b3: bool) -> impl std::future::Future<Output = ()> {
        async move {
            black_box(matches!(c, C::N1));
            let s = s;
            let k: [u64; 31] = black_box([0; 31]);
            black_box((b1, b2, b3));
            if let C::A(st, e) = c { inner(s, st, e).await; }
            black_box(&k);
        }
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, B, F>(_: fn(A, B) -> F) -> usize { pin::<F>() }
    fn glue5<A, B, C, D, G, F>(_: fn(A, B, C, D, G) -> F) -> usize { pin::<F>() }
    fn glue3<A, B, C, F>(_: fn(A, B, C) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue5(outer) ^ glue3(inner) ^ pin::<Stream>() ^ pin::<X>() ^ pin::<W>() ^ pin::<Leaf<303, 191>>() ^ pin::<Leaf<304, 191>>() ^ pin::<Leaf<305, 191>>() }
}

pub mod c297 {
    use std::hint::black_box;
    use super::a280::{leaf, Leaf, Z};
    unsafe extern "C" { fn free(p: *mut u8); }
    #[repr(C)]
    pub struct Must { z: (Z<310, 0>, Z<310, 1>, Z<310, 2>, Z<310, 3>, Z<310, 4>, Z<310, 5>, Z<310, 6>, Z<310, 7>, Z<310, 8>, Z<310, 9>, Z<310, 10>, Z<310, 11>), p: [u64; 2] }
    #[repr(C)]
    pub struct Opts { outlive: Must, inner: *mut u8 }
    impl Drop for Opts { fn drop(&mut self) { unsafe { free(self.inner) } } }
    #[repr(C)]
    pub struct Db { z: (Z<313, 0>, Z<313, 1>, Z<313, 2>, Z<313, 3>, Z<313, 4>, Z<313, 5>, Z<313, 6>, Z<313, 7>, Z<313, 8>, Z<313, 9>, Z<313, 10>, Z<313, 11>), p: [u64; 28] }
    async fn cfut() {
        leaf::<311, 4>().await;
        std::future::ready(()).await;
        let h: Option<std::num::NonZeroU64> = black_box(None);
        let h2: Option<std::num::NonZeroU64> = black_box(None);
        let s: String = black_box(String::new());
        let g: [u64; 2] = black_box([0; 2]);
        leaf::<312, 54>().await;
        black_box(s);
        black_box((h, h2, g));
    }
    async fn bfut(f: bool) { cfut().await; black_box(f); }
    async fn afut() { bfut(black_box(true)).await; }
    pub async fn outer(u: [u64; 8]) {
        black_box(u);
        let opts = Opts { outlive: Must { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; 2] }, inner: black_box(std::ptr::null_mut()) };
        let path: String = black_box(String::new());
        let db = Db { z: (Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0), Z(0)), p: [0; 28] };
        afut().await;
        black_box((&opts, &path, &db));
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, F>(_: fn(A) -> F) -> usize { pin::<F>() }
    fn glue0<F>(_: fn() -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(outer) ^ glue0(afut) ^ glue(bfut) ^ glue0(cfut) ^ pin::<Must>() ^ pin::<Db>() ^ pin::<Leaf<311, 4>>() ^ pin::<Leaf<312, 54>>() }
}


/// 0x2ac8ac0 / 0x2cab890 / 0x5a5bd80: drop glue of four nested async fn futures (state bytes +0xd98, +0xd90,
/// +0xd88, +0xd82). The third takes 80 + X + 40 bytes of upvars (X at +0x50); the innermost takes X, drops it,
/// then awaits Y (+0x8e8) under one drop flag (+0xd81) with a saved u8 (+0xd80). X and Y are opaque stand-ins
/// for the out-of-line glues 0x2a9d0a0 and 0x2aa3f90 (and their copies).
pub mod d113 {
    use std::hint::black_box;
    use super::a280::{leaf, Leaf, Unw};
    pub fn mk<const ID: usize, const N: usize>() -> Unw<ID, N> { super::a280::unw() }
    async fn dfut(x: Unw<330, 133>) { drop(x); let l = leaf::<331, 145>(); drop(super::a280::Z::<332, 0>(0)); let k: u8 = black_box(0); l.await; black_box(k); }
    async fn cfut(_a: [u64; 10], x: Unw<330, 133>, _b: [u64; 5]) { dfut(x).await; }
    async fn bfut() { cfut(black_box([0; 10]), black_box(mk()), black_box([0; 5])).await; }
    pub async fn afut() { bfut().await; }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue0<F>(_: fn() -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue0(afut) ^ pin::<Unw<330, 133>>() ^ pin::<Leaf<331, 145>>() }
}

/// 0x2aa3e30 / 0x2c8f290: drop glue of an async fn future (state byte +0xde0) that awaits the d113 future inside an
/// 8-byte-tailed wrapper (+0x38) and keeps, across that await, an enum at +0x8 (a Vec of 56-byte values whose
/// capacity hosts the niche, or a BTreeMap whose drop is inlined) and 16 Copy bytes. Stand-in types; the
/// never-inlined BTreeMap consumer `coll` is a build device that makes rustc inline the map drop.
pub mod e338 {
    use std::hint::black_box;
    use std::collections::BTreeMap;
    pub struct Wrap<F>(pub F, pub u64);
    impl<F: std::future::Future> std::future::Future for Wrap<F> {
        type Output = F::Output;
        fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<F::Output> {
            black_box(self.1);
            unsafe { self.map_unchecked_mut(|w| &mut w.0) }.poll(cx)
        }
    }
    pub enum M { L(Vec<[u64; 7]>, u32), Map(BTreeMap<u64, u64>) }
    #[inline(never)]
    pub fn coll(m: BTreeMap<u64, u64>) -> Vec<(u64, u64)> { m.into_iter().collect() }
    pub async fn efut(u: u64) { black_box(u); let m: M = black_box(M::L(Vec::new(), 0)); let w: [u64; 2] = black_box(Default::default()); Wrap(super::d113::afut(), black_box(0)).await; black_box(&m); black_box(w); }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, F>(_: fn(A) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { black_box(coll as fn(_) -> _); glue(efut) ^ pin::<super::a280::Unw<330, 133>>() ^ pin::<super::a280::Leaf<331, 145>>() }
}

/// 0x2abfa20: drop glue of an async fn state machine (state byte +0x98). Probe g438.
pub mod g438 {
    use std::hint::black_box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use super::a280::{leaf, Leaf, Unw};
    #[repr(C)]
    pub struct Vt { f: [usize; 4], slow: unsafe fn(*const Hdr) }
    #[repr(C)]
    pub struct Hdr { state: AtomicUsize, q: usize, vt: &'static Vt }
    /// Join handle stand-in: drop is tokio drop_join_handle_fast / drop_join_handle_slow.
    pub struct Jh(*const Hdr);
    unsafe impl Send for Jh {}
    impl Drop for Jh {
        fn drop(&mut self) {
            let h = unsafe { &*self.0 };
            if h.state.compare_exchange(0xcc, 0x84, Ordering::Release, Ordering::Relaxed).is_ok() { return; }
            unsafe { (h.vt.slow)(self.0) }
        }
    }
    impl std::future::Future for Jh {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
            if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        }
    }
    #[inline(never)]
    pub fn spawn(a: Arc<dep::P0>, n: Option<Box<str>>) -> Jh { black_box((a, n)); Jh(black_box(std::ptr::null())) }
    #[inline(never)]
    pub fn spawn2(n: Option<Box<str>>, a: Arc<dep::P0>) -> Jh { spawn(a, n) }
    fn jfut(a: Arc<dep::P0>, n: Option<Box<str>>, m: [u64; 4]) -> impl std::future::Future<Output = ()> { async move { let h = spawn2(n, a); h.await; black_box(m); } }
    /// Stand-in for the awaited future whose glue is 0x2abfeb0 (0x3a8 bytes, state byte +0x3a0).
    pub enum Tag { T0, T1, T2, T3 }
    pub struct Kf(Unw<350, 114>, Tag);
    impl std::future::Future for Kf {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
            if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        }
    }
    pub fn kfut() -> Kf { Kf(super::a280::unw(), Tag::T0) }
    pub async fn gfut(s: String, c: [u64; 3]) {
        let mut a: Arc<dep::P0> = black_box(Arc::new(dep::P0([0; 4])));
        let w: [u64; 3] = black_box([0; 3]);
        let v: [u64; 3] = black_box([0; 3]);
        let mut n: Option<Box<str>>;
        jfut(a.clone(), black_box(None), black_box([0; 4])).await;
        {
            let x: [u64; 5] = black_box([0; 5]);
            n = black_box(None);
            let l = kfut();
            drop(super::a280::Z::<351, 0>(0));
            l.await;
            black_box(x);
            black_box(n);
        }
        {
            let y: u64 = black_box(0);
            kfut().await;
            black_box(y);
        }
        black_box(&s);
        if black_box(false) { drop(a); a = black_box(Arc::new(dep::P0([0; 4]))); }
        black_box((c, w, v));
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, B, F>(_: fn(A, B) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(gfut) ^ pin::<Kf>() }
}

/// 0x29ede50 / 0x5637fd0: drop glue of a struct with an enum (Vec of 32-byte values or BTreeMap), a Vec of 72-byte
/// Copy values and a Vec of 0x128-byte values with out-of-line glue. Layout stand-in. Probe i419.
pub mod i419 {
    use std::collections::BTreeMap;
    use std::hint::black_box;
    use super::a280::Unw;
    pub struct T(pub Unw<419, 35>);
    pub enum E { V(Vec<[u64; 4]>, u32), M(BTreeMap<u64, u64>) }
    pub struct S { pub e: E, pub a: Vec<[u64; 9]>, pub b: Vec<T> }
    #[inline(never)]
    pub fn collect(m: BTreeMap<u64, u64>) -> Vec<(u64, u64)> { m.into_iter().collect() }
    fn pin<X>() -> usize { black_box(std::ptr::drop_in_place::<X> as *const () as usize) }
    #[inline(never)]
    pub fn keep() -> usize { pin::<S>() ^ pin::<T>() ^ pin::<Unw<419, 35>>() ^ black_box(collect as fn(BTreeMap<u64, u64>) -> Vec<(u64, u64)>) as usize }
}
/// 0x2a9f4a0: drop glue of an async fn future (state byte +0x1aca, one suspend point). Probe m788.
pub mod m788 {
    use std::hint::black_box;
    use std::collections::BTreeMap;
    use super::a280::Unw;
    #[repr(u32)]
    pub enum X { A([u64; 28]), B(Unw<7887, 26>), C }
    pub struct Rd(pub [u64; 36]);
    impl std::future::Future for Rd {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
            if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        }
    }
    pub async fn f(p0: Unw<7880, 377>, q1: Unw<7881, 2>, q2: Unw<7882, 2>, q3: Unw<7883, 2>, q4: Unw<7884, 2>, q5: Unw<7885, 2>, q6: Unw<7886, 2>, r: u64) {
        let m: Option<BTreeMap<u64, u64>> = black_box(None);
        let k: [u64; 7] = black_box([0; 7]);
        let b: Box<X> = black_box(Box::new(X::C));
        let a: Box<X> = black_box(Box::new(X::C));
        let z: u16 = black_box(0);
        Rd(black_box([0; 36])).await;
        black_box((&p0, &q1, &q2, &q3, &q4, &q5, &q6, &r, &m, &k, &b, &a, z));
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, B, C, D, E, G, H, I, F>(_: fn(A, B, C, D, E, G, H, I) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(f) ^ pin::<Unw<7887, 26>>() ^ pin::<Unw<7880, 377>>() ^ pin::<Unw<7881, 2>>() ^ pin::<Unw<7882, 2>>() ^ pin::<Unw<7883, 2>>() ^ pin::<Unw<7884, 2>>() ^ pin::<Unw<7885, 2>>() ^ pin::<Unw<7886, 2>>() ^ pin::<BTreeMap<u64, u64>>() }
}
/// 0x2ac67f0 / 0x2ca8ff0: drop glue of an async fn future (state byte +0x52d, two suspend points). Probe k1058.
pub mod k1058 {
    use std::hint::black_box;
    use std::sync::Arc;
    use super::a280::{leaf, unw, Unw};
    use dep::{P0, P1, P2, P3, P4, P5, P6};
    pub struct Rd(pub [u64; 4]);
    impl std::future::Future for Rd {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
            if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        }
    }
    pub struct Nd(pub [u64; 2]);
    pub struct Big(pub Unw<7901, 20>, pub Unw<7909, 30>, pub Vec<Unw<7910, 4>>);
    pub struct S { pub x: std::num::NonZeroU64, pub a: Arc<P3>, pub s: String }
    pub async fn g(a: Unw<7902, 84>) {
        black_box(a);
        let w: u64 = black_box(0);
        leaf::<7903, 343>().await;
        black_box(w);
    }
    fn arc<T>(t: T) -> Arc<T> { black_box(Arc::new(t)) }
    pub async fn f(x: std::time::Duration, mut p: Arc<P0>, mut q: Arc<P1>, n: u32, b: bool) {
        black_box((x, n, b));
        let c = arc(P2([0; 4]));
        if black_box(false) { drop(q); }
        if black_box(false) { drop(p); }
        let e: bool = black_box(false);
        q = arc(P1([0; 4]));
        p = arc(P0([0; 4]));
        if black_box(false) { drop(q); }
        if black_box(false) { drop(p); }
        let z = Nd(black_box([0; 2]));
        Box::pin(leaf::<7904, 553>()).await;
        let bx: Box<Big> = black_box(Box::new(Big(unw(), unw(), Vec::new())));
        let o: Option<S> = black_box(None);
        let hf = arc(P0([0; 4]));
        let t68 = unw::<7905, 2>();
        let he = arc(P0([0; 4]));
        let a88 = arc(P4([0; 4]));
        let d90: [u64; 41] = black_box([0; 41]);
        let hd = arc(P0([0; 4]));
        let hc = arc(P0([0; 4]));
        let a1d8 = arc(P5([0; 4]));
        let t1e0 = unw::<7906, 90>();
        let hb = arc(P0([0; 4]));
        let ha = arc(P0([0; 4]));
        let a4c0 = arc(P6([0; 4]));
        let t4c8 = unw::<7907, 3>();
        let t4f0 = unw::<7908, 5>();
        black_box(z);
        let fut = g(unw());
        if black_box(true) {
            drop((ha, hb, hc, hd, he, hf));
            fut.await;
            black_box(e);
            black_box((&c, &bx, &o, &t68, &a88, &d90, &a1d8, &t1e0, &a4c0, &t4c8, &t4f0));
            if black_box(false) { black_box((bx, t68, a88, a1d8, t1e0, a4c0, t4f0)); }
        }
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, B, C, D, E, F>(_: fn(A, B, C, D, E) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(f) ^ pin::<Unw<7901, 20>>() ^ pin::<Unw<7909, 30>>() ^ pin::<Unw<7910, 4>>() ^ pin::<Unw<7902, 84>>() ^ pin::<Unw<7905, 2>>() ^ pin::<Unw<7906, 90>>() ^ pin::<Unw<7907, 3>>() ^ pin::<Unw<7908, 5>>() ^ pin::<super::a280::Leaf<7903, 343>>() ^ pin::<super::a280::Leaf<7904, 553>>() ^ pin::<S>() }
}
/// 0x2a973a0 / 0x2c85400: drop glue of an async fn future (state byte +0x21, three suspend points). Probe y913.
pub mod y913 {
    use std::hint::black_box;
    use std::sync::Arc;
    use super::a280::{leaf, unw};
    use super::g438::Jh;
    use super::k1058::{Big, S};
    use dep::{P0, P1};
    #[inline(never)]
    pub fn sp(k: usize) -> Jh { black_box(k); unsafe { std::mem::transmute::<usize, Jh>(black_box(8usize)) } }
    pub async fn inner(s: String) {
        black_box(s);
        let z: [u64; 4] = black_box([0; 4]);
        sp(1).await;
        black_box(z);
    }
    pub async fn w(k: u64, j: u64) {
        black_box((k, j));
        inner(black_box(String::new())).await;
    }
    pub async fn f1(p: Arc<P0>, q: Arc<P1>) {
        leaf::<7911, 540>().await;
        black_box((&p, &q));
    }
    pub async fn y(x: std::time::Duration, p: Arc<P0>, q: Arc<P1>, b: bool) {
        black_box((x, b));
        {
            let m: u64 = black_box(0);
            let bx: Box<Big> = black_box(Box::new(Big(unw(), unw(), Vec::new())));
            let v1: String = black_box(String::new());
            let v2: String = black_box(String::new());
            let v3: String = black_box(String::new());
            w(0, 0).await;
            black_box((&m, &bx, &v1, &v2, &v3));
        }
        f1(p, q).await;
        {
            let bx2: Box<Big> = black_box(Box::new(Big(unw(), unw(), Vec::new())));
            let o: Option<S> = black_box(None);
            let v4: String = black_box(String::new());
            let v5: String = black_box(String::new());
            w(1, 1).await;
            black_box((&bx2, &o, &v4, &v5));
        }
    }
    fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
    fn glue<A, B, C, D, F>(_: fn(A, B, C, D) -> F) -> usize { pin::<F>() }
    fn gl2<A, B, F>(_: fn(A, B) -> F) -> usize { pin::<F>() }
    #[inline(never)]
    pub fn keep() -> usize { glue(y) ^ gl2(f1) ^ pin::<S>() ^ pin::<super::a280::Leaf<7911, 540>>() }
}
