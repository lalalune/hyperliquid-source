//! Rebuild of node 115 drop glues 0x5a48650 and 0x5a44740. 0x5a48650: the future of async fn x<T>((&u64, u64), T) awaiting async fn
//! y<T>(u64, u64, u64, T, u64, u64, bool), which builds OuterG { f: T, inner: Inner } and holds it across a
//! yield; T = the async move block future of fut(). The reference in x's argument gives the coroutine a niche,
//! which keeps rustc from sorting the 0x1bc0-byte y future to offset 0. Types from 0x5a411d0/0x5a41a80 are kept.
//! 0x5a44740: the future of async fn x2<T>((&u64, u64), T) awaiting y2<T>(T, five u64, bool), which builds
//! OuterG { f: t, inner } and then a 40-byte local held across the yield; T = F, a 0x4d8-byte stand-in whose fields
//! sit in UnsafeCell so F has no niche (with a niche rustc moves F to offset 0 of x2's future).
//! 0x5a486d0: the future of async fn y3<T>(four u64, T, two u64, bool), same body as y, dropped on its own.
//! 0x5a44a60: the future of async fn y4<F>(F, five u64, bool), y2's shape but awaiting a 1-byte ready future and
//! not holding the bool across it, dropped on its own.
//! 0x5b133d0: drop of Box<Bg>, Bg a 0x2a00-byte stand-in whose drop stays out of line (in the target the boxed
//! value is a future, drop 0x5b0aa00).
//! 0x2aa29c0 / 0x2c8e900: drops of Box<Bg2> / Box<Bg3>, two distinct 0x1158-byte stand-ins with outlined drops
//! (distinct so rustc does not merge the two identical drop functions).
//! 0x2aa2190 / 0x2c8e090: drops of Sx / Sx2 = { (&u64, u64, u64), Arc<W>, U (upstream type with a Drop impl), Z
//! (out-of-line drop, niche hidden by UnsafeCell) }; the leading reference keeps the niche at offset 0.
//! 0x2aaa060 / 0x2c928c0: drops of Sy / Sy2 = { (&u64, u64, u64), HashMap with 40-byte Copy entries and a zero-size
//! hasher, U, Z }.
//! 0x2ab4880 / 0x2c9a120: drops of Sv<Zt> / Sv<Zt5> = { f: Z (outlined drop), s: String, w: Wv }, Wv an upstream
//! { Vec<u8>, [u64; 3] } with a Drop impl that may panic.
//! 0x2aad8a0: drop of Box<Qe>, Qe = enum { A(u32), B(UnsafeCell<Pl>), C(u32) } of 0xe8 bytes (u32 tag, only B drops).
//! 0x5a56f00: drop of T3 = { Arc<W>, Arc<W2>, Arc<W2> }; W and W2 (upstream, Box<dyn Any> payloads) make every
//! drop_slow able to unwind, which gives the two landing pads and the panic_in_cleanup call of the target.
//! 0x2df9c40: drop of Sq = { o: Option<G>, s: String, w: Wv } (Wv upstream with a Drop impl over a Vec<u8>).
//! 0x2aba8d0 / 0x2c9dc30: drops of Sk / Sk2 = { k: Nz, a: Arc<W> / Arc<W2> }; Nz's Drop writes zeros with a volatile
//! store, then assigns the 32-byte constant ONE = [1, 0, 0, 0] (read from .rodata in both binaries).
//! 0x2ac9270: drop of Sw<Zt> = { s: String, a: Arc<W>, z: Z (outlined drop) }; caller 0x2af8be0 (consensus/server.rs).
use std::hint::black_box;
use std::sync::Arc;
use std::collections::{BTreeMap, HashMap};
use future_field_up::*;
pub struct F { pub a: std::cell::UnsafeCell<Vec<String>>, pub b: std::cell::UnsafeCell<HashMap<u64, String>>, pub c: std::cell::UnsafeCell<BTreeMap<u64, Vec<u8>>>, pub pad: [u64; 143] }
pub struct G { pub s: Vec<String>, pub m: BTreeMap<u64, String>, pub h: HashMap<u64, Vec<u64>> }
pub enum E { A(Arc<W>), B(Arc<V>) }
pub struct Inner { pub e: E, pub g: G }
pub struct Outer { pub f: F, pub inner: Inner }
#[inline(never)] pub fn mf(n: u64) -> F { F { a: vec![format!("{n}")].into(), b: HashMap::new().into(), c: BTreeMap::new().into(), pad: [n; 143] } }
#[inline(never)] pub fn mg(n: u64) -> G { G { s: vec![format!("{n}")], m: BTreeMap::new(), h: HashMap::new() } }
#[inline(never)] pub fn me(n: u64) -> E { if n % 2 == 0 { E::A(Arc::new(W { f: Box::new(n) })) } else { E::B(Arc::new(V { v: (n as u32).into() })) } }
#[inline(never)] pub fn eat(s: Outer) -> usize { let r = black_box(&s) as *const Outer as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn eat2(s: Outer, t: Outer) -> usize { let r = (black_box(&s) as *const Outer as usize) + (black_box(&t) as *const Outer as usize); if black_box(r) == 7 { panic!("y") } r }
#[inline(never)] pub fn eatf(s: F) -> usize { let r = black_box(&s) as *const F as usize; if black_box(r) == 7 { panic!("f") } r }
#[inline(never)] pub fn eatg(s: G) -> usize { let r = black_box(&s) as *const G as usize; if black_box(r) == 7 { panic!("g") } r }
#[inline(never)] pub fn eati(s: Inner) -> usize { let r = black_box(&s) as *const Inner as usize; if black_box(r) == 7 { panic!("i") } r }
pub struct Outer2<Fu> { pub f: Fu, pub inner: Inner }
async fn big(n: u64) -> usize {
    let a = vec![n; 3];
    tokio::task::yield_now().await;
    let pad = [n; 388];
    let s = format!("{n}");
    tokio::task::yield_now().await;
    let h: HashMap<u64, String> = (0..n).map(|i| (i, format!("{i}"))).collect();
    tokio::time::sleep(std::time::Duration::from_millis(n)).await;
    let b: BTreeMap<u64, Vec<String>> = (0..n).map(|i| (i, vec![format!("{i}")])).collect();
    tokio::task::yield_now().await;
    let w = Arc::new(s.clone());
    tokio::time::sleep(std::time::Duration::from_millis(n + 1)).await;
    black_box((&a, &pad, &s, &h, &b, &w)).0.len()
}
pub fn fut(c: [u64; 11]) -> impl std::future::Future<Output = usize> {
    async move { big(c[0]).await + c[10] as usize }
}
#[inline(never)] pub fn eato<Fu>(s: Outer2<Fu>) -> usize { let r = black_box(&s) as *const Outer2<Fu> as usize; if black_box(r) == 7 { panic!("o") } r }
#[inline(never)] pub fn eato2<Fu>(s: Outer2<Fu>, t: Outer2<Fu>) -> usize { let r = (black_box(&s) as *const Outer2<Fu> as usize) + (black_box(&t) as *const Outer2<Fu> as usize); if black_box(r) == 7 { panic!("p") } r }

pub struct OuterG<T> { pub f: T, pub inner: Inner }
#[inline(never)] pub fn mi(k: u64) -> Inner { Inner { e: me(k), g: mg(k) } }
#[inline(never)] pub fn eatq<Q>(s: OuterG<Q>) -> usize { let r = black_box(&s) as *const OuterG<Q> as usize; if black_box(r) == 7 { panic!("q") } r }
pub async fn y<T>(a: u64, a2: u64, a3: u64, t: T, k: u64, q: u64, b: bool) -> usize { let o = OuterG { f: t, inner: mi(k + q + a + a2 + a3) }; tokio::task::yield_now().await; eatq(o) + b as usize }
pub async fn x<T>(p: (&'static u64, u64), t: T) -> usize { let (a, b) = (*p.0, p.1); y(a, b, a, t, b, a, a == 1).await + p.1 as usize }
#[inline(never)] pub fn eatx<Q>(q: Q) -> usize { let r = black_box(&q) as *const Q as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn rt_poll<Q: std::future::Future<Output = usize>>(q: Q) -> usize { let rt = tokio::runtime::Builder::new_current_thread().build().unwrap(); rt.block_on(q) }
pub async fn y2<T>(t: T, k1: u64, k2: u64, k3: u64, k4: u64, k5: u64, c: bool) -> usize { let o = OuterG { f: t, inner: mi(1) }; let z = [k1 ^ 1, k2 ^ 2, k3 ^ 3, k4 ^ 4, k5 ^ 5]; tokio::task::yield_now().await; eatq(o) + c as usize + black_box(z)[4] as usize }
pub async fn x2<T>(p: (&'static u64, u64), t: T) -> usize { let (a, b) = (*p.0, p.1); y2(t, a, b, a, b, a, a == 1).await }
pub async fn y3<T>(a: u64, a2: u64, a3: u64, a4: u64, t: T, k: u64, q: u64, b: bool) -> usize { let o = OuterG { f: t, inner: mi(k + q + a + a2 + a3 + a4) }; tokio::task::yield_now().await; eatq(o) + b as usize }
pub async fn y4<T>(t: T, k1: u64, k2: u64, k3: u64, k4: u64, k5: u64, c: bool) -> usize { let o = OuterG { f: t, inner: mi(1 + c as u64) }; let z = [k1 ^ 1, k2 ^ 2, k3 ^ 3, k4 ^ 4, k5 ^ 5]; std::future::ready(()).await; eatq(o) + 0 + black_box(z)[4] as usize }
pub struct Bg { pub a: F, pub g: G, pub g2: G, pub g3: G, pub e: E, pub e2: E, pub pad: [u64; 1149] }
#[inline(never)] pub fn eatb(b: Box<Bg>) -> usize { let r = black_box(&b) as *const Box<Bg> as usize; if black_box(r) == 7 { panic!("b") } r }
pub struct Bg2 { pub a: F, pub g: G, pub g2: G, pub g3: G, pub e: E, pub e2: E, pub pad: [u64; 360] }
pub struct Bg3 { pub a: F, pub g: G, pub g2: G, pub g3: G, pub g4: G, pub e: E, pub pad: [u64; 350] }
#[inline(never)] pub fn eatb2<B>(b: Box<B>) -> usize { let r = black_box(&b) as *const Box<B> as usize; if black_box(r) == 7 { panic!("b2") } r }
pub struct Zt { pub g: G, pub g2: G, pub g3: G, pub e: E, pub e2: E }
pub struct Sx { pub p: (&'static u64, u64, u64), pub a: Arc<W>, pub u: U, pub z: std::cell::UnsafeCell<Zt> }
#[inline(never)] pub fn eats(s: Sx) -> usize { let r = black_box(&s) as *const Sx as usize; if black_box(r) == 7 { panic!("s") } r }
#[inline(never)] pub fn eatz(s: Zt) -> usize { let r = black_box(&s) as *const Zt as usize; if black_box(r) == 7 { panic!("z") } r }
pub struct Zt2 { pub g: G, pub g2: G, pub e: E, pub e2: E, pub e3: E }
pub struct Sx2 { pub p: (&'static u64, u64, u64), pub a: Arc<W>, pub u: U, pub z: std::cell::UnsafeCell<Zt2> }
#[inline(never)] pub fn eats2(s: Sx2) -> usize { let r = black_box(&s) as *const Sx2 as usize; if black_box(r) == 7 { panic!("s2") } r }
#[inline(never)] pub fn eatz2(s: Zt2) -> usize { let r = black_box(&s) as *const Zt2 as usize; if black_box(r) == 7 { panic!("z2") } r }
#[derive(Default)] pub struct Hz(u64);
impl std::hash::Hasher for Hz { fn finish(&self) -> u64 { self.0 } fn write(&mut self, b: &[u8]) { for x in b { self.0 = self.0.rotate_left(5) ^ *x as u64; } } }
pub type Mz = HashMap<u64, [u64; 4], std::hash::BuildHasherDefault<Hz>>;
pub struct Sy { pub p: (&'static u64, u64, u64), pub m: Mz, pub u: U, pub z: std::cell::UnsafeCell<Zt> }
pub struct Sy2 { pub p: (&'static u64, u64, u64), pub m: Mz, pub u: U, pub z: std::cell::UnsafeCell<Zt2> }
#[inline(never)] pub fn eaty<Q>(s: Q) -> usize { let r = black_box(&s) as *const Q as usize; if black_box(r) == 7 { panic!("y") } r }
pub struct Zt5 { pub g: G, pub g2: G, pub g3: G, pub e: E, pub e2: E, pub e3: E }
pub struct Sv<Z> { pub f: std::cell::UnsafeCell<Z>, pub s: String, pub w: Wv }
pub struct Pl { pub g: G, pub e: E, pub e2: E, pub q: [u64; 12] }
pub enum Qe { A(u32), B(std::cell::UnsafeCell<Pl>), C(u32) }
static NN: u64 = 5;
pub struct T3 { pub a: Arc<W>, pub b: Arc<W2>, pub c: Arc<W2> }
#[inline(never)] pub fn eatt3(t: T3) -> usize { let r = black_box(&t) as *const T3 as usize; if black_box(r) == 7 { panic!("t") } r }
pub struct Sq { pub o: Option<G>, pub s: String, pub w: Wv }
#[inline(never)] pub fn eatsq(t: Sq) -> usize { let r = black_box(&t) as *const Sq as usize; if black_box(r) == 7 { panic!("t") } r }
pub const ONE: [u64; 4] = [1, 0, 0, 0];
pub struct Nz(pub [u64; 4]);
impl Drop for Nz { fn drop(&mut self) { unsafe { std::ptr::write_volatile(&mut self.0, [0u64; 4]); } self.0 = ONE; } }
pub struct Sk { pub k: Nz, pub a: Arc<W> }
pub struct Sk2 { pub k: Nz, pub a: Arc<W2> }
#[inline(never)] pub fn eatsk(t: Sk) -> usize { let r = black_box(&t) as *const Sk as usize; if black_box(r) == 7 { panic!("t") } r }
#[inline(never)] pub fn eatsk2(t: Sk2) -> usize { let r = black_box(&t) as *const Sk2 as usize; if black_box(r) == 7 { panic!("t") } r }
pub struct Sw<Z> { pub s: String, pub a: Arc<W>, pub z: std::cell::UnsafeCell<Z> }
pub trait Tr { fn go(&self) -> u64; }
pub trait Tr2 { fn go2(&self) -> u64; }
pub struct Hb(pub Vec<u64>);
impl Tr for Hb { fn go(&self) -> u64 { self.0.len() as u64 } }
impl Tr2 for Hb { fn go2(&self) -> u64 { self.0.len() as u64 + 1 } }
pub struct Xa { pub g: G, pub g2: G, pub e: E, pub pad: [u64; 51] }
pub struct Xb { pub g: G, pub e: E, pub e2: E, pub pad: [u64; 61] }
pub struct Ya { pub g: G, pub g2: G, pub e: E }
pub struct Zr<X, D: ?Sized> { pub x: std::cell::UnsafeCell<X>, pub y: std::cell::UnsafeCell<Ya>, pub b: (Box<D>, u64) }
fn main() {
    let nz = black_box(17u64);
    black_box(eaty(Zr::<Xa, dyn Tr> { x: Xa { g: mg(nz), g2: mg(nz), e: me(nz), pad: [nz; 51] }.into(), y: Ya { g: mg(nz), g2: mg(nz), e: me(nz) }.into(), b: (Box::new(Hb(vec![nz])), nz) }));
    black_box(eaty(Zr::<Xb, dyn Tr2> { x: Xb { g: mg(nz), e: me(nz), e2: me(nz), pad: [nz; 61] }.into(), y: Ya { g: mg(nz), g2: mg(nz), e: me(nz) }.into(), b: (Box::new(Hb(vec![nz])), nz) }));
    black_box(eaty(Xa { g: mg(nz), g2: mg(nz), e: me(nz), pad: [nz; 51] })); black_box(eaty(Xb { g: mg(nz), e: me(nz), e2: me(nz), pad: [nz; 61] })); black_box(eaty(Ya { g: mg(nz), g2: mg(nz), e: me(nz) }));
    let nw = black_box(16u64); black_box(eaty(Sw { s: format!("{nw}"), a: Arc::new(W { f: Box::new(nw) }), z: Zt { g: mg(nw), g2: mg(nw), g3: mg(nw), e: me(nw), e2: me(nw) }.into() }));
    let nk = black_box(6u64); black_box(eatsk(Sk { k: Nz([nk; 4]), a: Arc::new(W { f: Box::new(nk) }) })); black_box(eatsk2(Sk2 { k: Nz([nk; 4]), a: Arc::new(W2 { f: Box::new(nk), n: 1 }) }));
    let nr = black_box(4u64); black_box(eatsq(Sq { o: Some(mg(nr)), s: format!("{nr}"), w: Wv { v: vec![1u8; nr as usize], x: [nr; 3] } }));
    let nq = black_box(3u64); black_box(eatt3(T3 { a: Arc::new(W { f: Box::new(nq) }), b: Arc::new(W2 { f: Box::new(nq), n: 1 }), c: Arc::new(W2 { f: Box::new(nq), n: 2 }) }));
    let nr = black_box(15u64); black_box(eaty(Box::new(if nr > 3 { Qe::B(Pl { g: mg(nr), e: me(nr), e2: me(nr), q: [nr; 12] }.into()) } else if nr == 2 { Qe::C(3) } else { Qe::A(nr as u32) }))); black_box(eaty(Pl { g: mg(nr), e: me(nr), e2: me(nr), q: [nr; 12] }));
    let nv = black_box(14u64); black_box(eaty(Sv { f: Zt { g: mg(nv), g2: mg(nv), g3: mg(nv), e: me(nv), e2: me(nv) }.into(), s: format!("{nv}"), w: Wv { v: vec![1u8; nv as usize], x: [nv; 3] } })); black_box(eaty(Sv { f: Zt5 { g: mg(nv), g2: mg(nv), g3: mg(nv), e: me(nv), e2: me(nv), e3: me(nv) }.into(), s: format!("{nv}"), w: Wv { v: vec![2u8; nv as usize], x: [nv; 3] } })); black_box(kwv(Wv { v: vec![3u8; 3], x: [nv; 3] })); black_box(eaty(Zt5 { g: mg(nv), g2: mg(nv), g3: mg(nv), e: me(nv), e2: me(nv), e3: me(nv) }));
    let ny = black_box(12u64); let mut mz = Mz::default(); mz.insert(ny, [ny; 4]); black_box(eaty(Sy { p: (&NN, ny, ny), m: mz.clone(), u: U { v: [ny; 5] }, z: Zt { g: mg(ny), g2: mg(ny), g3: mg(ny), e: me(ny), e2: me(ny) }.into() })); black_box(eaty(Sy2 { p: (&NN, ny, ny), m: mz, u: U { v: [ny; 5] }, z: Zt2 { g: mg(ny), g2: mg(ny), e: me(ny), e2: me(ny), e3: me(ny) }.into() }));
    let nt = black_box(11u64); black_box(eats2(Sx2 { p: (&NN, nt, nt), a: Arc::new(W { f: Box::new(nt) }), u: U { v: [nt; 5] }, z: Zt2 { g: mg(nt), g2: mg(nt), e: me(nt), e2: me(nt), e3: me(nt) }.into() })); black_box(eatz2(Zt2 { g: mg(nt), g2: mg(nt), e: me(nt), e2: me(nt), e3: me(nt) }));
    let ns = black_box(10u64); black_box(eats(Sx { p: (&NN, ns, ns), a: Arc::new(W { f: Box::new(ns) }), u: U { v: [ns; 5] }, z: Zt { g: mg(ns), g2: mg(ns), g3: mg(ns), e: me(ns), e2: me(ns) }.into() })); black_box(eatz(Zt { g: mg(ns), g2: mg(ns), g3: mg(ns), e: me(ns), e2: me(ns) })); black_box(ku(U { v: [ns; 5] }));
    let nc = black_box(9u64); black_box(eatb2(Box::new(Bg2 { a: mf(nc), g: mg(nc), g2: mg(nc), g3: mg(nc), e: me(nc), e2: me(nc), pad: [nc; 360] }))); black_box(eatb2(Box::new(Bg3 { a: mf(nc), g: mg(nc), g2: mg(nc), g3: mg(nc), g4: mg(nc), e: me(nc), pad: [nc; 350] })));
    let nb = black_box(7u64); black_box(eatb(Box::new(Bg { a: mf(nb), g: mg(nb), g2: mg(nb), g3: mg(nb), e: me(nb), e2: me(nb), pad: [nb; 1149] })));
    let n4 = black_box(6u64); black_box(eatx(y4(mf(n4), n4, n4, n4, n4, n4, n4 == 1))); black_box(rt_poll(y4(mf(n4), n4, n4, n4, n4, n4, n4 == 2)));
    let n3 = black_box(4u64); black_box(eatx(y3(n3, n3, n3, n3, fut([n3; 11]), n3, n3, n3 == 1))); black_box(rt_poll(y3(n3, n3, n3, n3, fut([n3; 11]), n3, n3, n3 == 2)));
    let nn = black_box(3u64); black_box(eatx(x((&NN, nn), fut([nn; 11])))); black_box(eatx(x2((&NN, nn), mf(nn))));
    black_box(rt_poll(x((&NN, nn), fut([nn; 11])))); black_box(rt_poll(x2((&NN, nn), mf(nn))));
    let n = black_box(std::env::args().count() as u64);
    let mk = |k: u64| Outer { f: mf(k), inner: Inner { e: me(k), g: mg(k) } };
    black_box(eat(mk(n))); black_box(eat2(mk(n + 1), mk(n)));
    black_box(eatf(mf(n))); black_box(eatg(mg(n))); black_box(eati(Inner { e: me(n), g: mg(n) }));
    let mo = |k: u64| Outer2 { f: fut([k; 11]), inner: Inner { e: me(k), g: mg(k) } };
    black_box(eato(mo(n))); black_box(eato2(mo(n), mo(n + 1)));
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    black_box(rt.block_on(fut([n; 11])));
    black_box(kw(Arc::new(W { f: Box::new(1u8) }))); black_box(kv(Arc::new(V { v: 0.into() })));
}
