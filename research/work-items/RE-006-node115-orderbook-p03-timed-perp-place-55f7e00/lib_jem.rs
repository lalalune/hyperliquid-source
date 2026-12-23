//! RE-006 node #115: timed perp order placement 0x55f7e00 (ExL), 1,834 B, perp twin of the timed spot placement
//! 0x55f8b70 (RE-006-node115-orderbook-p03-timed-spot-place-55f8b70). The spot modules stay in this file because
//! they share the types; only the perp body is compared here. Partial: the build differs from #115 (see README).
//!
//! Independently authored from the disassembly. Names and field meanings are inferences; callees are
//! placeholders with the call shape seen in the target. Nothing built here is ever run.
//! One `mod` per function: codegen-units=256 puts each in its own unit, as the callees need.
use core::hint::black_box;
use std::collections::BTreeMap;
use std::time::Instant;

/// Global allocator shim with the call shape of a jemalloc GlobalAlloc (sized deallocation through
/// `sdallocx`). The symbols stay unresolved; nothing built here is ever run.
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // Prefixed names: LLVM would treat a plain malloc / sdallocx declaration specially.
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

/// Error enum (0x70 B). Only `Reject` and `SpotOff` are built here. The owning variants are
/// placeholders: they keep the drop glue a large out-of-line function, as `0x5630000` is.
#[derive(Debug)]
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Nested(Vec<Vec<String>>, Box<[String; 9]>) = 0x3d,
    Map(BTreeMap<String, Vec<String>>) = 0x9a,
    NotListed(usize) = 0x66,
    Reject { reason: u8, asset: u32 } = 0xc9,
    Pairs(Vec<(String, String)>, Vec<Box<dyn core::any::Any + Send>>) = 0xf1,
    SpotOff = 0x108,
    NoDex = 0x156,
    Mixed(BTreeMap<u64, String>, Vec<(Vec<u64>, String)>) = 0x160,
    Last = 0x1a1,
}


pub struct Fill(pub [u64; 9]);
pub struct Status(pub [u64; 81]);
pub struct Resp { pub st: Vec<Status>, pub more: Option<Vec<u64>>, pub _z: [u64; 7] }
const _: [(); 0x70] = [(); size_of::<Result<Resp, L1Err>>()];
#[repr(C)]
pub struct X { pub v: Option<Vec<[u64; 4]>>, pub z: [u64; 4] }
pub enum Src { Place { v: Vec<Fill>, x: X, a: u64, b: u64 }, Other, Other2 }
#[repr(C)]
pub struct Order { pub qty: Option<u64>, pub _a: [u64; 2], pub px: u64, pub asset: usize, pub flag: bool, pub _b: [u8; 0x17] }
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[repr(C)]
pub struct Quotes(pub [u64; 4]);
pub struct Bbo { pub bid: Option<core::num::NonZeroU64>, pub ask: Option<core::num::NonZeroU64>, pub _n: u64 }
#[repr(C)]
pub struct Book { _p0: [u64; 21], pub quotes: Quotes, _p1: [u64; 11] }
const _: [(); 0x120] = [(); size_of::<Book>()];
#[repr(C)]
pub struct Meta { _a: u64, pub quote: u64, _b: [u64; 2] }
pub struct PerpDex(pub [u64; 5]);
#[repr(C)]
pub struct AK { pub asset: u64, pub kind: u64 }
#[repr(C)]
pub struct Req<'a> { pub order: Order, pub src: Src, pub ak: &'a AK, pub user: &'a User }
pub struct BTree { pub root: Option<core::ptr::NonNull<u8>>, pub height: usize, pub len: usize }
pub enum Search { Found(usize, usize, usize), GoDown(usize, usize, usize) }
pub enum AssetSet { Small(std::collections::VecDeque<(u64, [u64; 4])>), Large(BTree) }
pub trait Observer {
    fn slot_18(&self);
    fn slot_20(&self);
    fn placed(&self, user: User, flag: bool, ntl: f64, slip: Option<f64>, at: Instant);
    fn rejected(&self, user: User, r: &Result<Resp, L1Err>, at: Instant);
    fn slot_38(&self);
}
pub mod callee {
    use super::*;
    #[inline(never)]
    pub fn dq_search(d: &std::collections::VecDeque<(u64, [u64; 4])>, k: &u64) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
    }
    #[inline(never)]
    pub fn search(node: core::ptr::NonNull<u8>, height: usize, k: &u64) -> Search {
        black_box((node, height, k));
        black_box(Search::GoDown(0, 0, 0))
    }
    #[inline(never)]
    pub fn bbo_perp(q: &Quotes) -> Bbo {
        black_box(q);
        black_box(Bbo { bid: None, ask: None, _n: 1 })
    }
    #[inline(never)]
    pub fn bbo(q: &Quotes) -> Bbo {
        black_box(q);
        black_box(Bbo { bid: None, ask: None, _n: 0 })
    }
}
impl AssetSet {
    #[inline]
    pub fn contains_key(&self, k: &u64) -> bool {
        match self {
            AssetSet::Small(d) => callee::dq_search(d, k).is_ok(),
            AssetSet::Large(m) => match m.root {
                None => false,
                Some(r) => matches!(callee::search(r, m.height, k), Search::Found(..)),
            },
        }
    }
}
pub mod quote {
    use super::*;
    pub fn mid(q: &Bbo) -> Option<core::num::NonZeroU64> {
        q.bid.zip(q.ask).and_then(|(b, a)| core::num::NonZeroU64::new((b.get() & a.get()).wrapping_add((b.get() ^ a.get()) >> 1)))
    }
}
pub mod ntl {
    pub fn ntl(qty: Option<u64>, px: u64) -> Option<u64> {
        qty.unwrap_or(0).checked_mul(px).filter(|n| *n < i64::MAX as u64)
    }
}
unsafe extern "Rust" {
    #[link_name = "ob_one_in"]
    safe fn one_in(n: u32) -> bool;
}
use std::cell::Cell;
macro_rules! exchange {
    ($m:ident, $Ex:ident, $perps:literal, $placed:literal, $books:literal, $listed:literal, $obs:literal) => {
        #[repr(C)]
        pub struct $Ex {
            _p0: [u8; 0x90],
            pub meta: Vec<Meta>,
            _p1a: [u8; $perps - 0xa8],
            pub perps: Vec<PerpDex>,
            _p1: [u8; $placed - $perps - 24],
            pub placed: Cell<u64>,
            pub accepted: Cell<u64>,
            _p2: [u8; $books - $placed - 16],
            pub spot_books: Vec<Book>,
            _p3: [u8; $listed - $books - 24],
            pub listed: AssetSet,
            _p4: [u8; $obs - $listed - 32],
            pub observer: Option<Box<dyn Observer>>,
        }
        pub mod $m {
            use super::*;
            #[inline(never)]
            pub fn place_perp(ex: &$Ex, mut user: User, f: bool, di: usize, k: &u64, req: Req) -> Result<Resp, L1Err> {
                if black_box(1) == 2 { panic!("p") }
                black_box((ex, &mut user, f, di, k, &req));
                black_box(Ok(Resp { st: Vec::new(), more: None, _z: [0; 7] }))
            }
            #[inline(never)]
            pub fn perp_book(asset: usize, ex: &$Ex) -> &Book {
                black_box(asset);
                black_box(&ex.spot_books[0])
            }
            #[inline(never)]
            pub fn place(o: Order, mut user: User, s: Src, ex: &$Ex) -> Result<Resp, L1Err> {
                if black_box(1) == 2 { panic!("p") }
                black_box((&o, &mut user, &s, ex));
                black_box(Ok(Resp { st: Vec::new(), more: None, _z: [0; 7] }))
            }
        }
    };
}
exchange!(ex_l, ExL, 0x1330, 0x16d0, 0x4648, 0x4b38, 0x4de8);
exchange!(ex_m, ExM, 0x7c0, 0xb60, 0x3ad8, 0x3fc8, 0x4278);

macro_rules! plc {
    ($m:ident, $caller:ident, $x:ident, $Ex:ident, $f:ident) => {
        pub mod $m {
            use super::{$x::*, *};
            #[inline(never)]
            pub fn drop_one(e: L1Err, f: bool) {
                if f { black_box(1); }
                drop(e)
            }
            #[inline(never)]
            fn $f<F: FnOnce(&$Ex) -> Result<Resp, L1Err>>(ex: &$Ex, f: F) -> Result<Resp, L1Err> {
                let timed = one_in(50);
                let start = timed.then(Instant::now);
                let r = f(ex);
                if let Some(s) = start {
                    let _ = s.elapsed();
                }
                r
            }
            pub fn drive(ex: &$Ex, order: Order, v: Vec<Fill>, x: X, pb: &u64, pa: &u64, user: &User) -> Result<Resp, L1Err> {
                $f(ex, move |ex| {
                    let qty = order.qty;
                    let px = order.px;
                    let asset = order.asset;
                    let flag = order.flag;
                    let now = Instant::now();
                    ex.placed.set(ex.placed.get().saturating_add(1));
                    let r;
                    let src = Src::Place { b: *pb, v, x, a: *pa };
                    if ex.listed.contains_key(&(asset as u64)) || ex.meta[asset].quote != 0 {
                        let o = order; let s = src; r = place(o, *user, s, ex);
                    } else {
                        r = Err(L1Err::NotListed(asset));
                        drop(src);
                    }
                    if r.is_ok() {
                        ex.accepted.set(ex.accepted.get().saturating_add(1));
                        if ex.observer.is_some() {
                            let ntl = ntl::ntl(qty, px).unwrap();
                            let ntl = ntl as i64 as f64 / 1e8;
                            let mid = quote::mid(&callee::bbo(&ex.spot_books[asset].quotes));
                            if let Some(o) = &ex.observer {
                                let slip = mid.map(|m| m.get() as f64 / px as f64 - 1.0);
                                o.placed(*user, flag, ntl, slip, now);
                            }
                        }
                    } else if let Some(o) = &ex.observer {
                        o.rejected(*user, &r, now);
                    }
                    r
                })
            }
        }
        pub mod $caller {
            use super::{$m::*, *};
            pub fn call(ex: &$Ex, order: Order, v: Vec<Fill>, x: X, pb: &u64, pa: &u64, user: &User) -> Result<Resp, L1Err> {
                drive(ex, order, v, x, pb, pa, user)
            }
        }
    };
}
macro_rules! plcp {
    ($m:ident, $x:ident, $Ex:ident, $f:ident) => {
        pub mod $m {
            use super::{$x::*, *};
            #[inline(never)]
            fn $f<F: FnOnce(&$Ex) -> Result<Resp, L1Err>>(ex: &$Ex, f: F) -> Result<Resp, L1Err> {
                let timed = one_in(50);
                let start = timed.then(Instant::now);
                let r = f(ex);
                if let Some(s) = start {
                    let _ = s.elapsed();
                }
                r
            }
            pub fn drive(ex: &$Ex, order: Order, v: Vec<Fill>, x: X, pb: &u64, pa: &u64, user: &User) -> Result<Resp, L1Err> {
                $f(ex, move |ex| {
                    let qty = order.qty;
                    let px = order.px;
                    let asset = order.asset;
                    let flag = order.flag;
                    let now = Instant::now();
                    ex.placed.set(ex.placed.get().saturating_add(1));
                    let src = Src::Place { b: *pb, v, x, a: *pa };
                    let di = asset / 10_000;
                    let _ = ex.perps.get(di).ok_or(L1Err::NoDex).unwrap();
                    let u = *user;
                    let ak = AK { asset: asset as u64, kind: 2 };
                    let r = place_perp(ex, *user, false, di, &ak.kind, Req { order, src, ak: &ak, user: &u });
                    if r.is_ok() {
                        ex.accepted.set(ex.accepted.get().saturating_add(1));
                        if ex.observer.is_some() {
                            let ntl = ntl::ntl(qty, px).unwrap();
                            let ntl = ntl as i64 as f64 / 1e8;
                            let mid = quote::mid(&callee::bbo_perp(&perp_book(asset, ex).quotes));
                            if let Some(o) = &ex.observer {
                                let slip = mid.map(|m| m.get() as f64 / px as f64 - 1.0);
                                o.placed(*user, flag, ntl, slip, now);
                            }
                        }
                    } else if let Some(o) = &ex.observer {
                        o.rejected(*user, &r, now);
                    }
                    r
                })
            }
        }
    };
}
plcp!(plp_a, ex_l, ExL, ob_timed_t55f7e00);
plc!(plc_a, caller_a, ex_l, ExL, ob_timed_t55f8b70);
plc!(plc_b, caller_b, ex_m, ExM, ob_timed_t55f9290);

type Call<E> = fn(&E, Order, Vec<Fill>, X, &u64, &u64, &User) -> Result<Resp, L1Err>;
pub static KEEP: (Call<ExL>, Call<ExL>, Call<ExM>, fn(L1Err, bool), fn(L1Err, bool)) = (plc_a::drive, plp_a::drive, plc_b::drive, plc_a::drop_one, plc_b::drop_one);
