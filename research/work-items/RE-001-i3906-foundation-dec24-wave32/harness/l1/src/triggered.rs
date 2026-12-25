//! Node #115 `0x23fdb60`: the waiting orders of one asset that a new oracle price sets off.
use crate::{clearinghouse::*, dex_registry::clearinghouses::Clearinghouses, l1_map::L1Map, terms::*, ticks::*};
use std::mem::offset_of;

#[repr(C)]
pub struct Orders {
    pub x: [u64; 4],
    pub waiting: L1Map<u64, Waiting>,
    pub y: [u64; 3],
}
pub struct Sides(pub [L1Map<u64, [u64; 16]>; 2]);
#[repr(C)]
pub struct Book {
    pub x: [u64; 21],
    pub sides: Sides,
    pub users: L1Map<User, Orders>,
    pub y: u64,
    pub asset: u64,
    pub z: u64,
}
const _: () = assert!(
    offset_of!(Book, sides) == 0xa8 && offset_of!(Book, users) == 0xe8 && offset_of!(Book, asset) == 0x110 && size_of::<Orders>() == 0x58
);
#[repr(C)]
pub struct Triggered {
    pub orders: Vec<(u64, User)>,
    pub mid: Px,
    pub px: Px,
    pub asset: u64,
}

impl Sides {
    /// Stand-in for node #115 `0x22f6370`, the best bid and ask.
    #[inline(never)]
    pub fn best(&self) -> [Option<Px>; 2] {
        [0, 1].map(|i| self.0[i].iter().next().and_then(|(k, _)| Px::new((*k as i64).unsigned_abs())))
    }
    #[inline]
    pub fn mid(&self) -> Option<Px> {
        let [bid, ask] = self.best();
        let x = bid.map_or(0, |x| x.get()).midpoint(ask.map_or(0, |x| x.get()));
        if bid.is_none() | ask.is_none() { None } else { Px::new(x) }
    }
}

#[inline]
fn notional(px: Px, sz: u64) -> Option<u64> {
    px.get().checked_mul(sz).filter(|n| *n <= u64::MAX / 10)
}

trait From {
    fn from(self, best: Px, side: Side) -> Option<Px>;
}
impl From for Offset {
    /// The price at this distance behind the best one.
    #[inline]
    fn from(self, best: Px, side: Side) -> Option<Px> {
        let unit = match side {
            Side::A => -100_000.0,
            Side::B => 100_000.0,
        };
        Some(match self {
            Offset::Percent(v) => moved(best, v as f64 / unit),
            Offset::Amount(v) => match side {
                Side::A => Px::new(best.get().saturating_sub(v))?,
                Side::B => best.checked_add(v)?,
            },
        })
    }
}

/// Follow the best price since the order was placed, set the limit price, and tell whether the order goes off.
#[inline]
fn trailing_hit(t: &mut Trailing, dex: &Clearinghouse, asset: u64, px: Px) -> bool {
    let side = t.terms.side;
    let sell = side == Side::A;
    let Some(sz) = t.terms.sz else { return false };
    let Some(best) = t.best else {
        if let Some(start) = t.start {
            if reached(px, start, sell) && notional(px, sz).is_some() {
                t.best = Some(px)
            }
        }
        return false;
    };
    let best = if reached(px, best, sell) && notional(px, sz).is_some() {
        t.best = Some(px);
        px
    } else {
        best
    };
    let Some(trigger) = t.offset.from(best, side) else { return false };
    t.terms.limit_px = with_ticks(dex, asset, trigger, 0.1, sell);
    if !reached(trigger, px, sell) {
        return false;
    }
    true
}

impl Book {
    #[inline(never)]
    pub fn triggered(&mut self, dexes: &Clearinghouses) -> Option<Triggered> {
        let asset = self.asset;
        self.sides.mid().map(|mid| {
            let dex = dexes.of(asset);
            let px = dex.oracle.px(asset % 10_000);
            let mut out = Vec::new();
            for (user, orders) in self.users.iter_mut() {
                let user = *user;
                for (oid, waiting) in orders.waiting.iter_mut() {
                    let oid = *oid;
                    match waiting {
                        Waiting::Trigger(t) => {
                            if !t.hit(px) {
                                continue;
                            }
                        }
                        Waiting::Trailing(t) => {
                            if !trailing_hit(t, dex, asset, px) {
                                continue;
                            }
                        }
                    }
                    let terms = match waiting {
                        Waiting::Trigger(t) => &t.terms,
                        Waiting::Trailing(t) => &t.terms,
                    };
                    let Terms { sz, reduce_only, side, .. } = *terms;
                    let sz = if reduce_only { dex.reducible(user, self.asset, sz, side) } else { sz };
                    out.push((sz.unwrap_or(0), (oid, user)));
                }
            }
            out.sort_by_key(|x| x.0);
            Triggered { orders: out.into_iter().map(|(_, order)| order).collect(), mid, px, asset }
        })
    }
}
