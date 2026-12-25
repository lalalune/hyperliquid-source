//! RE-006 #3915. Spot trigger row and condition text, static comparison only.
//! MIT projections from RE-006-i3915-children (allocator),
//! RE-004-node115-spot-twap-compiled (key and scale) and
//! RE-004-i3908-b5-prices-at-precision (trigger text) and RE-006-i3915-slab-row (row layout).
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
pub use meta::{Meta, token};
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
const POW: [f64; 256] = {
    let mut p = [1.; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};
/// Separate module: ThinLTO imports the display name, so its literal stays in memory.
pub mod names {
    use super::*;
    pub fn name(id: &u64) -> Coin {
        if *id == 0 {
            return Coin("PURR/USDC".into());
        }
        let text = if *id < 100_000_000 {
            format!("{}{}", '@', *id)
        } else {
            format!("{}{}", '#', *id - 100_000_000)
        };
        Coin(text)
    }
}
use names::name;
pub struct Coin(String);
pub mod keys {
    use super::*;
    pub fn key(m: &Meta, index: usize) -> u64 {
        let token = m.pairs[index][0];
        // Archive-only projection. Requires an external lookup with the declared ABI.
        match unsafe { lookup(&m.outcomes, token) } {
            Ok(Some((n, s))) => add(add(n.saturating_mul(10), s as u64), 100_000_000),
            _ => index as u64,
        }
    }
}
use keys::key;
/// The price conversion borrows its quantity. That local promotes together with the name.
pub mod scale {
    use super::*;
    pub fn amount(m: &Meta, index: usize, n: u64) -> f64 {
        if n == 0 {
            0.
        } else {
            let exp = token(m, m.pairs[index][0])[72];
            n as f64 / POW[exp as usize]
        }
    }
    pub fn price(m: &Meta, index: usize, n: &u64) -> f64 {
        let n = *n;
        let pair = &m.pairs[index];
        let a = pair[0];
        let b = pair[1];
        let exp = token(m, b)[73] - token(m, a)[72];
        n as f64 / POW[exp as usize]
    }
}
use scale::*;
type User = [u8; 20];
#[repr(C)]
pub struct Book([u64; 34], usize);
pub struct Row {
    coin: Coin,
    side: bool,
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
#[repr(C)]
pub struct Order {
    lots: Option<u64>,
    a: [u64; 4],
    ids: Vec<u64>,
    kind: [u64; 2],
    b: [u64; 7],
    limit: u64,
    time: u64,
    reduce: bool,
    cloid: Option<[u8; 16]>,
    side: bool,
    trigger: Trigger,
}
#[repr(C)]
struct Trigger(u64, u8, bool);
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
#[inline(never)]
fn describe(t: &Trigger, m: &Meta, side: bool, i: usize) -> String {
    fn at(tokens: &[[u8; 344]], n: usize) -> &[u8; 344] {
        tokens.get(n).unwrap()
    }
    let direction = if side ^ t.2 { "above" } else { "below" };
    let pair = &m.pairs[i];
    let tokens = &m.tokens[..];
    let [a, b, _, _] = *pair;
    let exp = at(tokens, b)[73] - at(tokens, a)[72];
    format!(
        "Price {} {}",
        direction,
        amount::Amount(t.0 as f64 / POW[exp as usize])
    )
}
#[inline(never)]
unsafe fn normal(b: &Book, t: &Order, user: User, id: u64, m: &Meta) -> Row {
    let i = b.1;
    let Order {
        side,
        limit,
        lots,
        reduce,
        time,
        kind: [k, v],
        cloid,
        trigger: Trigger(n, ..),
        ..
    } = *t;
    let sym = key(m, i);
    let coin = name(&sym);
    let size = match lots {
        None => 0.,
        Some(x) => amount(m, i, x),
    };
    Row {
        coin,
        side,
        price: price(m, i, &limit),
        amount: size,
        id,
        time,
        trigger: describe(&t.trigger, m, side, i),
        active: true,
        px: price(m, i, &n),
        children: children(Context {
            ids: t.ids.iter(),
            book: b,
            user: &user,
            meta: m,
        }),
        position: lots.is_none(),
        reduce,
        name: unsafe { kind(k, v) },
        orig: size,
        tif: 5,
        cloid,
    }
}

/// # Safety
/// Static archive only. Requires compatible Rust lookup, collector and kind
/// definitions respecting these projections and returning valid owned values.
#[unsafe(no_mangle)]
pub unsafe fn render(b: &Book, t: &Order, user: User, id: u64, m: &Meta) -> Row {
    unsafe { normal(b, t, user, id, m) }
}
// Preserve the borrowed trigger ABI for the separate text comparison.
#[unsafe(no_mangle)]
static DESCRIPTION: fn(&Trigger, &Meta, bool, usize) -> String = describe;

#[cfg(test)]
use tests::{collect, kind, lookup};
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    pub(super) unsafe fn lookup(n: &u64, _: usize) -> Result<Option<(u64, bool)>, Error> {
        match *n {
            0 => Ok(None),
            1 => Err(Error::Missing),
            _ => Ok(Some((*n, true))),
        }
    }
    pub(super) unsafe fn kind(k: u64, v: u64) -> String {
        format!("{k}/{v}")
    }
    pub(super) unsafe fn collect(c: Context<'_>) -> Vec<Row> {
        assert_eq!(c.ids.as_slice(), &[0, u64::MAX]);
        assert_eq!(c.user, &[3; 20]);
        assert_eq!(c.book.1, 0);
        assert_eq!(c.meta.tokens.len(), 2);
        vec![]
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
    fn layout() {
        assert_eq!(size_of::<Order>(), 200);
        assert_eq!(offset_of!(Order, ids), 0x30);
        assert_eq!(offset_of!(Order, kind), 0x48);
        assert_eq!(offset_of!(Order, limit), 0x90);
        assert_eq!(offset_of!(Order, cloid), 0xa1);
        assert_eq!(offset_of!(Order, side), 0xb2);
        assert_eq!(offset_of!(Order, trigger), 0xb8);
        assert_eq!(offset_of!(Trigger, 2), 9);
        assert_eq!(size_of::<Row>(), 168);
        assert_eq!(offset_of!(Row, children), 0x30);
        assert_eq!(offset_of!(Row, amount), 0x68);
        assert_eq!(offset_of!(Row, orig), 0x88);
        assert_eq!(offset_of!(Row, position), 0x92);
        assert_eq!(offset_of!(Row, tif), 0xa5);
    }
    #[test]
    fn trigger_rows() {
        for (lots, position, qty) in [
            (None, true, 0.),
            (Some(0), false, 0.),
            (Some(50), false, 0.5),
            (Some(u64::MAX), false, u64::MAX as f64 / 100.),
        ] {
            for (side, stop, word) in [
                (false, false, "below"),
                (false, true, "above"),
                (true, false, "above"),
                (true, true, "below"),
            ] {
                let t = Order {
                    lots,
                    a: [0; 4],
                    ids: vec![0, u64::MAX],
                    kind: [2, 17],
                    b: [0; 7],
                    limit: 1250,
                    time: 9,
                    reduce: true,
                    cloid: Some([8; 16]),
                    side,
                    trigger: Trigger(2500, 0, stop),
                };
                let r = unsafe { render(&Book([0; 34], 0), &t, [3; 20], 14, &meta()) };
                assert_eq!((r.amount, r.orig, r.position), (qty, qty, position));
                assert_eq!((r.price, r.px), (1.25, 2.5));
                assert_eq!((r.id, r.time, r.side, r.tif), (14, 9, side, 5));
                assert_eq!(r.trigger, format!("Price {word} 2.5"));
                assert_eq!(r.coin.0, "PURR/USDC");
                assert_eq!(r.name, "2/17");
                assert!(r.active && r.reduce && r.children.is_empty());
                assert_eq!(r.cloid, Some([8; 16]));
            }
        }
    }
    #[test]
    fn symbol_boundaries() {
        let mut m = meta();
        m.outcomes = 1;
        assert_eq!(key(&m, 0), 0);
        assert_eq!(name(&99_999_999).0, "@99999999");
        assert_eq!(name(&100_000_000).0, "#0");
        m.outcomes = u64::MAX;
        assert_eq!(key(&m, 0), u64::MAX);
    }
    #[test]
    fn scale_errors() {
        let mut m = meta();
        let t = Trigger(0, 0, false);
        assert_eq!(describe(&t, &m, false, 0), "Price below 0");
        assert!(std::panic::catch_unwind(|| describe(&t, &m, false, 1)).is_err());
        m.tokens[1][73] = 1;
        assert!(std::panic::catch_unwind(|| describe(&t, &m, false, 0)).is_err());
        m.tokens.clear();
        assert_eq!(amount(&m, 0, 0), 0.);
        assert!(std::panic::catch_unwind(|| describe(&t, &m, false, 0)).is_err());
    }
}
