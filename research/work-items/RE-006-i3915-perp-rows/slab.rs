//! RE-006 #3915. Perpetual slab row. Shared market and output projections.
#![allow(dead_code)]
include!("market.rs");
include!("row.rs");
include!("children.rs");
// Names follow MIT src/exchange/src/spot_status.rs.
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum OrderKind {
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
    kind: (OrderKind, u64),
    b: [u64; 7],
    limit: u64,
    time: u64,
    reduce: bool,
    cloid: Option<[u8; 16]>,
    side: bool,
    _padding: [u8; 5],
    priority: Option<u32>,
    lots: u64,
    original: u64,
    id: u64,
    user: User,
    position: bool,
    tif: u8,
}
/// # Safety
/// Only for static compilation with the declared Rust ABI. The linked
/// functions must respect the projections and return owned, valid values.
#[unsafe(no_mangle)]
pub unsafe fn slab(b: &Book, t: &Order, m: &Meta) -> (Row, Option<u32>) {
    let Order {
        lots,
        side,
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
    let symbol = names::symbol(m, i);
    let row = Row {
        coin: Coin(symbol),
        side,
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
use tests::{collect, kind};
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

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
    #[test]
    fn rendering() {
        use OrderKind::*;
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
                side: false,
                _padding: [0; 5],
                priority,
                lots: n,
                original: orig,
                id: 33,
                user: [7; 20],
                position: true,
                tif: 4,
            };
            let (r, p) = unsafe { slab(&Book([0; 34], 10000), &order, &meta()) };
            assert_eq!(p, priority);
            assert_eq!(r.coin.0, "TEST");
            assert_eq!(r.trigger, label);
            assert_eq!(r.name, format!("{}/42", k as u64));
            assert_eq!((r.id, r.time, r.tif, r.cloid), (33, 9, 4, Some([8; 16])));
            assert_eq!(
                (r.price, r.amount, r.orig),
                (1.25, n as f64 / 1000., orig as f64 / 1000.)
            );
            assert!(r.reduce && r.position && !r.active && !r.side && r.px == 0.);
        }
    }
}
