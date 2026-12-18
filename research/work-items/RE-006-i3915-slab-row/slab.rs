//! RE-006 #3915. Spot slab row and priority projection.
//! Key, scale, row and allocator follow MIT RE-006-i3915-trailing-price.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<[u8; 344]>,
    rest: [usize; 3],
    outcomes: u64,
}
#[repr(u8)]
pub enum Error {
    Missing = 2,
    Invalid = 4,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn lookup(outcomes: &u64, token: usize) -> Result<Option<(u64, bool)>, Error>;
}
fn add(a: u64, b: u64) -> u64 {
    let (x, o) = a.overflowing_add(b);
    if o { a.saturating_add(b) } else { x }
}
#[inline(always)]
fn key(m: &Meta, index: usize) -> u64 {
    let token = m.pairs[index][0];
    // Archive-only projection. Requires an external lookup with the declared ABI.
    match unsafe { lookup(&m.outcomes, token) } {
        Ok(Some((n, s))) => add(add(n.saturating_mul(10), s as u64), 100_000_000),
        _ => index as u64,
    }
}
#[inline(always)]
fn name(id: &u64) -> String {
    if *id == 0 {
        lit::purr().to_owned()
    } else if *id < 100_000_000 {
        format!("{}{}", '@', *id)
    } else {
        format!("{}{}", '#', id - 100_000_000)
    }
}
const POW: [f64; 256] = {
    let mut p = [1.; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};
fn token(m: &Meta, index: usize) -> &[u8; 344] {
    m.tokens.get(index).unwrap()
}
fn amount(m: &Meta, index: usize, n: u64) -> f64 {
    if n == 0 {
        0.
    } else {
        let exp = token(m, m.pairs[index][0])[72];
        n as f64 / POW[exp as usize]
    }
}
fn price(m: &Meta, index: usize, n: u64) -> f64 {
    let pair = &m.pairs[index];
    let exp = token(m, pair[1])[73] - token(m, pair[0])[72];
    n as f64 / POW[exp as usize]
}
pub mod lit {
    pub fn purr() -> &'static str {
        static DEFAULT: &str = "PURR/USDC";
        DEFAULT
    }
}
struct Coin(String);
type User = [u8; 20];
#[repr(C)]
pub struct Book([u64; 34], usize);
pub struct Row {
    coin: Coin,
    above: bool,
    price: f64,
    amount: f64,
    id: u64,
    time: u64,
    trigger: String,
    active: bool,
    px: f64,
    children: Vec<Row>,
    position: bool,
    reduce: bool,
    name: String,
    orig: f64,
    tif: u8,
    cloid: Option<[u8; 16]>,
}
// Names follow MIT src/exchange/src/spot_status.rs.
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum SpotOrderKind {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    VaultClose,
    SpotDustConversion,
    BorrowLiquidation,
    TwapSlice,
    TrailingStopMarket,
}
#[repr(C)]
pub struct Order {
    a: [u64; 10],
    ids: Vec<u64>,
    kind: (SpotOrderKind, u64),
    b: [u64; 7],
    limit: u64,
    time: u64,
    reduce: bool,
    cloid: Option<[u8; 16]>,
    above: bool,
    _padding: [u8; 5],
    priority: Option<u32>,
    lots: u64,
    original: u64,
    id: u64,
    user: User,
    position: bool,
    tif: u8,
}
#[repr(C)]
struct Context<'a> {
    ids: std::slice::Iter<'a, u64>,
    book: &'a Book,
    user: &'a User,
    meta: &'a Meta,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn kind(first: u64, second: u64) -> String;
    fn collect(ctx: Context<'_>) -> Vec<Row>;
}
#[inline(never)]
fn children(ctx: Context<'_>) -> Vec<Row> {
    unsafe { collect(ctx) }
}
/// # Safety
/// Only for static compilation with the declared Rust ABI. The linked
/// functions must respect the projections and return owned, valid values.
#[unsafe(no_mangle)]
pub unsafe fn slab(b: &Book, t: &Order, m: &Meta) -> (Row, Option<u32>) {
    let Order {
        lots,
        above,
        limit,
        reduce,
        time,
        kind: (k, v),
        id,
        position,
        user,
        original,
        tif,
        priority,
        cloid,
        ..
    } = *t;
    let i = b.1;
    let symbol = key(m, i);
    let row = Row {
        coin: Coin(name(&symbol)),
        above,
        price: price(m, i, limit),
        amount: amount(m, i, lots),
        id,
        time,
        trigger: if (k as u32) < 2 {
            "N/A".to_owned()
        } else {
            "Triggered".to_owned()
        },
        active: false,
        px: 0.,
        children: children(Context {
            ids: t.ids.iter(),
            book: b,
            user: &user,
            meta: m,
        }),
        position,
        reduce,
        name: unsafe { kind(k as u64, v) },
        orig: amount(m, i, original),
        tif,
        cloid,
    };
    (row, priority)
}

#[cfg(test)]
use tests::{collect, kind, lookup};
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    pub(super) unsafe fn lookup(_: &u64, _: usize) -> Result<Option<(u64, bool)>, Error> {
        Ok(None)
    }
    pub(super) unsafe fn kind(k: u64, v: u64) -> String {
        format!("{k}/{v}")
    }
    pub(super) unsafe fn collect(ctx: Context<'_>) -> Vec<Row> {
        assert_eq!(ctx.user, &[7; 20]);
        assert_eq!(ctx.ids.as_slice(), &[34, 55]);
        vec![]
    }

    #[test]
    fn offsets() {
        assert_eq!(size_of::<Order>(), 272);
        assert_eq!(offset_of!(Order, ids), 0x50);
        assert_eq!(offset_of!(Order, kind), 0x68);
        assert_eq!(offset_of!(Order, cloid), 0xc1);
        assert_eq!(offset_of!(Order, priority), 0xd8);
        assert_eq!(offset_of!(Order, user), 0xf8);
        assert_eq!(offset_of!(Order, tif), 0x10d);
        assert_eq!(size_of::<Row>(), 168);
        assert_eq!(offset_of!(Row, children), 0x30);
        assert_eq!(offset_of!(Row, orig), 0x88);
        assert_eq!(offset_of!(Row, position), 0x92);
        assert_eq!(offset_of!(Row, tif), 0xa5);
        assert_eq!(offset_of!((Row, Option<u32>), 1), 0xa8);
        assert_eq!(size_of::<(Row, Option<u32>)>(), 176);
    }
    fn meta() -> Meta {
        let mut tokens = vec![[0; 344]; 2];
        tokens[0][72] = 2;
        tokens[1][73] = 5;
        Meta {
            pairs: vec![[0, 1, 0, 0]],
            tokens,
            rest: [0; 3],
            outcomes: 0,
        }
    }
    #[test]
    fn rendering() {
        use SpotOrderKind::*;
        for (k, label, priority, n, orig) in [
            (Limit, "N/A", None, 0, 100),
            (Market, "N/A", Some(0), 50, 200),
            (TakeProfitMarket, "Triggered", Some(u32::MAX), 0, 0),
            (TrailingStopMarket, "Triggered", Some(1), 75, 100),
        ] {
            let order = Order {
                a: [0; 10],
                ids: vec![34, 55],
                kind: (k, 42),
                b: [0; 7],
                limit: 1250,
                time: 9,
                reduce: true,
                cloid: Some([8; 16]),
                above: false,
                _padding: [0; 5],
                priority,
                lots: n,
                original: orig,
                id: 33,
                user: [7; 20],
                position: true,
                tif: 4,
            };
            let (r, p) = unsafe { slab(&Book([0; 34], 0), &order, &meta()) };
            assert_eq!(p, priority);
            assert_eq!(r.coin.0, "PURR/USDC");
            assert_eq!(r.trigger, label);
            assert_eq!(r.name, format!("{}/42", k as u64));
            assert_eq!((r.id, r.time, r.tif, r.cloid), (33, 9, 4, Some([8; 16])));
            assert_eq!(
                (r.price, r.amount, r.orig),
                (1.25, n as f64 / 100., orig as f64 / 100.)
            );
            assert!(r.reduce && r.position && !r.active && !r.above && r.px == 0.);
        }
    }
    #[test]
    #[should_panic(expected = "subtract with overflow")]
    fn invalid_scale() {
        let mut m = meta();
        m.tokens[1][73] = 1;
        price(&m, 0, 1);
    }
    #[test]
    fn missing_token() {
        let mut m = meta();
        m.tokens.clear();
        assert_eq!(amount(&m, 0, 0), 0.);
        assert!(std::panic::catch_unwind(|| amount(&m, 0, 1)).is_err());
    }
}
