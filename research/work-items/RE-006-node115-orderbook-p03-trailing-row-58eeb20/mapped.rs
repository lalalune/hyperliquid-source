//! RE-006 #3915. Mapped trailing branch, static comparison only.
//! MIT projections from RE-006-i3915-children (allocator),
//! RE-004-node115-spot-twap-compiled (key and scale) and
//! RE-004-i3908-spot-meta-and-px-diff (finite conversion).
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
unsafe extern "Rust" {
    fn lookup(outcomes: &u64, token: usize) -> Result<Option<(u64, bool)>, Error>;
}
fn add(a: u64, b: u64) -> u64 {
    let (x, o) = a.overflowing_add(b);
    if o { a.saturating_add(b) } else { x }
}
#[inline(always)]
fn key(m: &Meta, index: usize) -> String {
    let token = m.pairs[index][0];
    // Archive-only projection. Requires an external lookup with the declared ABI.
    let id = match unsafe { lookup(&m.outcomes, token) } {
        Ok(Some((n, s))) => add(add(n.saturating_mul(10), s as u64), 100_000_000),
        _ => index as u64,
    };
    name(id)
}
#[inline(always)]
fn name(id: u64) -> String {
    if id == 0 {
        lit::purr().to_owned()
    } else if id < 100_000_000 {
        format!("{}{}", '@', id)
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
#[repr(C)]
pub struct Trailing {
    tag: u64,
    lots: u64,
    a: [u64; 7],
    kind: [u64; 2],
    b: [u64; 7],
    limit: u64,
    time: u64,
    reduce: bool,
    cloid: Option<[u8; 16]>,
    above: bool,
    gap: [u8; 5],
    absolute: bool,
    pad: [u8; 7],
    delta: u64,
    activation: u64,
    best: u64,
}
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
unsafe extern "Rust" {
    fn kind(first: u64, second: u64) -> String;
    fn other(b: &Book, ptr: *const u64, user: User, id: u64, m: &Meta) -> Row;
    fn condition(t: &Trailing, i: usize, m: &Meta) -> String;
}
#[inline(never)]
fn normal(b: &Book, ptr: *const u64, user: User, id: u64, m: &Meta) -> Row {
    unsafe { other(b, ptr, user, id, m) }
}
#[inline(never)]
fn describe(t: &Trailing, i: usize, m: &Meta) -> String {
    unsafe { condition(t, i, m) }
}
fn clamp_to_u64(x: f64) -> u64 {
    let x = x.max(0.0);
    let y = if x.is_finite() {
        if x > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            x
        }
    } else {
        0.0
    };
    y as u64
}
fn threshold(t: &Trailing) -> Option<u64> {
    let best = t.best;
    if best == 0 {
        return None;
    }
    let absolute = t.absolute;
    let n = t.delta;
    let v = if t.above {
        if absolute {
            best.saturating_sub(n)
        } else {
            let diff = n as f64 / -100000.;
            clamp_to_u64(((best as f64) * (1. + diff)).round()).max(1)
        }
    } else if absolute {
        best.checked_add(n)?
    } else {
        let diff = n as f64 / 100000.;
        clamp_to_u64(((best as f64) * (1. + diff)).round()).max(1)
    };
    if v == 0 { None } else { Some(v) }
}
#[cfg(not(test))]
#[unsafe(no_mangle)]
// SAFETY: archive requires definitions of the declared Rust calls that
// accept these prefix layouts and return valid, owned Strings and rows.
pub unsafe fn mapped(b: &Book, t: &Trailing, user: User, id: u64, m: &Meta) -> Row {
    if t.tag == 2 {
        return normal(b, &t.lots, user, id, m);
    }
    let i = b.1;
    let Trailing {
        above,
        limit,
        reduce,
        time,
        kind: [k, v],
        cloid,
        ..
    } = *t;
    let size = if t.tag as u32 == 1 {
        amount(m, i, t.lots)
    } else {
        0.
    };
    let coin = Coin(key(m, i));
    Row {
        coin,
        above,
        price: price(m, i, limit),
        amount: size,
        id,
        time,
        trigger: describe(t, i, m),
        active: true,
        px: threshold(t).map_or(0., |n| price(m, i, n)),
        children: vec![],
        position: false,
        reduce,
        name: unsafe { kind(k, v) },
        orig: size,
        tif: 5,
        cloid,
    }
}
const _: () = {
    assert!(std::mem::size_of::<Row>() == 168);
    assert!(std::mem::offset_of!(Row, cloid) == 0x94);
};
#[cfg(test)]
mod tests {
    use super::*;
    fn adjust(best: u64, above: bool, absolute: bool, delta: u64) -> Option<u64> {
        let t = Trailing {
            tag: 0,
            lots: 0,
            a: [0; 7],
            kind: [0; 2],
            b: [0; 7],
            limit: 0,
            time: 0,
            reduce: false,
            cloid: None,
            above,
            gap: [0; 5],
            absolute,
            pad: [0; 7],
            delta,
            activation: 123,
            best,
        };
        threshold(&t)
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Trailing>(), 216);
        assert_eq!(offset_of!(Trailing, best), 0xd0);
        assert_eq!(offset_of!(Trailing, delta), 0xc0);
        assert_eq!(offset_of!(Trailing, above), 0xb2);
        assert_eq!(offset_of!(Trailing, absolute), 0xb8);
        assert_eq!(offset_of!(Row, trigger), 0x18);
        assert_eq!(offset_of!(Row, px), 0x80);
        assert_eq!(offset_of!(Row, children), 0x30);
        assert_eq!(offset_of!(Row, tif), 0xa5);
    }
    #[test]
    fn zero_best_bypasses_both_modes() {
        for above in [false, true] {
            for absolute in [false, true] {
                assert_eq!(adjust(0, above, absolute, u64::MAX), None);
            }
        }
    }
    #[test]
    fn absolute_limits() {
        assert_eq!(adjust(9, true, true, 8), Some(1));
        assert_eq!(adjust(9, true, true, 9), None);
        assert_eq!(adjust(9, true, true, 10), None);
        assert_eq!(adjust(u64::MAX - 1, false, true, 1), Some(u64::MAX));
        assert_eq!(adjust(u64::MAX, false, true, 1), None);
    }
    #[test]
    fn percentages() {
        for (best, above, n, want) in [
            (1, false, 50000, 2),
            (3, true, 50000, 2),
            (10, true, 100000, 1),
            (10, true, 100001, 1),
            (10, false, 100000, 20),
            (u64::MAX, false, 100000, u64::MAX),
            ((1u64 << 53) + 1, false, 0, 1u64 << 53),
        ] {
            assert_eq!(adjust(best, above, false, n), Some(want));
        }
    }
}
