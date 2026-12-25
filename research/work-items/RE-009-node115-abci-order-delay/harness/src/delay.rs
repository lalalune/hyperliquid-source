//! Delay of an order action: post-only orders pass at once.
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Limit { tif: Tif },
    Trigger(Trigger),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Trigger {
    price: u64,
    is_market: bool,
    tpsl: Tpsl,
}

/// Error with 0x1a2 kinds; some of them own memory.
#[repr(u16)]
pub enum L1Error {
    Text(String) = 0,
    Pair([u64; 10], String) = 0x1a1,
}
const _: () = {
    assert!(size_of::<L1Error>() == 0x70);
    assert!(size_of::<Option<Kind>>() == 16);
};

#[repr(C)]
pub struct Action {
    head: [u64; 3],
    kind: Kind,
    gap: [u64; 2],
    asset: u32,
    rest: [u32; 5],
    slow: bool,
}

#[repr(C)]
pub struct Limits {
    head: [u64; 5],
    delay: f64,
}

#[inline]
fn orders(action: &Action) -> BTreeSet<(u32, Kind)> {
    let mut orders = BTreeSet::new();
    orders.extend(std::iter::once(action).map(|action| (action.asset, action.kind)));
    orders
}

/// 0x3d29510
#[inline(never)]
pub fn delay(action: &Action, limits: &Limits) -> Result<f64, L1Error> {
    let slow = action.slow;
    let orders = orders(action);
    let delay = limits.delay;
    if slow {
        return Ok(delay);
    }
    Ok(if orders.into_iter().any(|(_, kind)| !matches!(kind, Kind::Limit { tif: Tif::Alo })) { delay } else { 0.0 })
}

#[inline(never)]
pub fn u_rows(rows: BTreeSet<(u32, Kind)>) {
    for row in rows {
        std::hint::black_box(row);
    }
}
