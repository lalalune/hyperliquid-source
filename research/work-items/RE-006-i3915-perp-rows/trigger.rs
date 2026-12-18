//! RE-006 #3915. Perpetual trigger row. Shared market and output projections.
#![allow(dead_code)]
include!("market.rs");
include!("row.rs");
include!("children.rs");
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
#[inline(always)]
fn describe(t: &Trigger, m: &Meta, side: bool, i: usize) -> String {
    let direction = if side ^ t.2 { "above" } else { "below" };
    format!("Price {} {}", direction, amount::Amount(price(m, i, t.0)))
}
#[inline(never)]
unsafe fn normal(b: &Book, t: &Order, user: User, id: u64, m: &Meta) -> Row {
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
    let i = b.1;
    let coin = Coin(names::symbol(m, i));
    let size = match lots {
        None => 0.,
        Some(x) => amount(m, i, x),
    };
    Row {
        coin,
        side,
        price: price(m, i, limit),
        amount: size,
        id,
        time,
        trigger: describe(&t.trigger, m, side, i),
        active: true,
        px: price(m, i, n),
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
/// Static archive only. Requires compatible Rust allocator, collector and kind
/// definitions respecting these projections and returning valid owned values.
#[unsafe(no_mangle)]
pub unsafe fn render(b: &Book, t: &Order, user: User, id: u64, m: &Meta) -> Row {
    unsafe { normal(b, t, user, id, m) }
}

#[cfg(test)]
use tests::{collect, kind};
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    pub(super) unsafe fn kind(k: u64, v: u64) -> String {
        format!("{k}/{v}")
    }
    pub(super) unsafe fn collect(c: Context<'_>) -> Vec<Row> {
        assert_eq!(c.ids.as_slice(), &[0, u64::MAX]);
        assert_eq!(c.user, &[3; 20]);
        assert_eq!(c.book.1, 10000);
        assert_eq!(c.meta.infos.len(), 1);
        vec![]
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
            (Some(50), false, 0.05),
            (Some(u64::MAX), false, u64::MAX as f64 / 1000.),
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
                let r = unsafe { render(&Book([0; 34], 10000), &t, [3; 20], 14, &meta()) };
                assert_eq!((r.amount, r.orig, r.position), (qty, qty, position));
                assert_eq!((r.price, r.px), (1.25, 2.5));
                assert_eq!((r.id, r.time, r.side, r.tif), (14, 9, side, 5));
                assert_eq!(r.trigger, format!("Price {word} 2.5"));
                assert_eq!(r.coin.0, "TEST");
                assert_eq!(r.name, "2/17");
                assert!(r.active && r.reduce && r.children.is_empty());
                assert_eq!(r.cloid, Some([8; 16]));
            }
        }
    }
}
