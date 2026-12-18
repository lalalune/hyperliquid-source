//! RE-006 #3915. Perpetual trailing row. Arithmetic from the MIT spot trailing-price packet.
#![allow(dead_code)]
include!("market.rs");
include!("row.rs");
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
#[cfg(not(test))]
unsafe extern "Rust" {
    fn kind(first: u64, second: u64) -> String;
    fn condition(t: &Trailing, i: usize, m: &Meta) -> String;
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
#[inline(never)]
// SAFETY: archive requires definitions of the declared Rust calls that
// accept these prefix layouts and return valid, owned Strings and rows.
unsafe fn mapped(i: usize, t: &Trailing, id: u64, m: &Meta) -> Row {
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
    let coin = Coin(names::symbol(m, i));
    Row {
        coin,
        side: above,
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
/// # Safety
/// Requires compatible kind and description calls that produce owned strings.
#[unsafe(no_mangle)]
pub unsafe fn render(i: usize, t: &Trailing, id: u64, m: &Meta) -> Row {
    unsafe { mapped(i, t, id, m) }
}

#[cfg(test)]
unsafe fn kind(k: u64, v: u64) -> String {
    format!("{k}/{v}")
}
#[cfg(test)]
unsafe fn condition(t: &Trailing, i: usize, m: &Meta) -> String {
    assert_eq!(i, 10000);
    assert_eq!(m.dex, 1);
    t.best.to_string()
}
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

    #[test]
    fn row_fields() {
        for (tag, lots, qty) in [
            (0, 9, 0.),
            (1, 0, 0.),
            (1, 500, 0.5),
            (0x1_0000_0001, 500, 0.5),
        ] {
            let t = Trailing {
                tag,
                lots,
                a: [0; 7],
                kind: [10, 99],
                b: [0; 7],
                limit: 2000,
                time: 37,
                reduce: true,
                cloid: Some([2; 16]),
                above: true,
                gap: [0; 5],
                absolute: true,
                pad: [0; 7],
                delta: 50,
                activation: 200,
                best: 1050,
            };
            let r = unsafe { render(10000, &t, 9, &meta()) };
            assert_eq!((r.amount, r.orig, r.price, r.px), (qty, qty, 2., 1.));
            assert_eq!((r.id, r.time, r.tif, r.cloid), (9, 37, 5, t.cloid));
            assert!(r.active && r.reduce && r.side && !r.position && r.children.is_empty());
            assert_eq!(r.trigger, "1050");
            assert_eq!(r.name, "10/99");
            assert_eq!(r.coin.0, "TEST");
        }
    }
}
