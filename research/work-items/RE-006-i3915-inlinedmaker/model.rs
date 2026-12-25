// SPDX-License-Identifier: MIT
//! RE-006. Perpetual orderbook match at 0x23f5460, node #115.
#![allow(dead_code)]
use core::mem::{offset_of, size_of};
#[cfg(not(replay))]
mod allocator;

type User = [u8; 20];
type Cloid = Option<[u8; 16]>;
type Rows = Vec<[u64; 4]>;
// Builder field order, offsets and Option niche are tested on the pinned compiler.
pub struct Builder {
    fee: u64,
    user: User,
    rows: Rows,
}
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Bid,
    Ask,
}
impl Side {
    fn opposite(self) -> Self {
        match self {
            Self::Bid => Self::Ask,
            Self::Ask => Self::Bid,
        }
    }
}
#[repr(C)]
pub struct Maker {
    prefix: [u64; 15],
    builder: Option<Builder>,
    terms: [u64; 2],
    reduce_only: bool,
    client: Cloid,
    side: Side,
    flags: [u8; 13],
    lots: u64,
    other: u64,
    oid: u64,
    user: User,
}
#[repr(C)]
pub struct Taker {
    extra: Option<u64>,
    builder: Option<Builder>,
    bid: Option<u32>,
    price: u64,
    oid: u64,
    user: User,
    side: Side,
    client: Cloid,
}

#[repr(C)]
pub struct Exchange {
    head: [u64; 12],
    clock: [u32; 3],
    padding: [u8; 0x7c0 - 0x6c],
    houses: Vec<House>,
    tracker: [u8; 0x3c2],
    mode: u8,
}
#[repr(C)]
pub struct House([u64; 162]);
#[repr(u64)]
pub enum Kind {
    First,
    Second,
}
#[repr(C)]
pub struct Detail {
    kind: Kind,
    prefix: [u64; 4],
    rows: std::cell::UnsafeCell<Option<Rows>>,
    rest: [u64; 9],
}
pub struct Leg {
    user: User,
    position: Option<i64>,
    oid: u64,
    extra: Option<u64>,
    client: Cloid,
    builder: Option<Builder>,
    detail: Option<Detail>,
    priority: Option<u64>,
}
#[repr(C)]
pub struct Fill {
    legs: [Leg; 2],
    price: u64,
    asset: usize,
    lots: u64,
    notional: u64,
    zero: u64,
    clock: [u32; 3],
    side: Side,
}
#[repr(u16)]
#[derive(Debug)]
// Only the fieldless variants exercised here have interpreted meanings.
// Other payloads enforce the observed size, alignment and nontrivial drop.
// This projection does not attempt to instantiate unobserved error tags.
pub enum Failure {
    General = 0,
    Amount = 0x6d,
    Limit = 0xb6,
    Message(String) = 0xc3,
    Missing = 0x10a,
    Notional = 0x154,
    House = 0x156,
    Other(u64, Box<dyn std::error::Error + Send + Sync>) = 0x160,
    Envelope([u128; 6]) = 0x1a1,
}
#[repr(C)]
struct FeeRequest<'a> {
    builder: Option<&'a Builder>,
    asset: usize,
    tracker: &'a [u8; 0x3c2],
    user: User,
    mode: u8,
    taker: bool,
    side: Side,
}

#[cfg(not(replay))]
unsafe extern "Rust" {
    safe fn position(house: &House, user: User, asset: usize) -> i64;
    safe fn quote_priority(
        bid: u32,
        asset: usize,
        price: u64,
        lots: u64,
        world: &Exchange,
    ) -> Result<u64, Failure>;
}
#[inline(never)]
fn charge(bid: u32, asset: usize, price: u64, lots: u64, world: &Exchange) -> Result<u64, Failure> {
    quote_priority(bid, asset, price, lots, world)
}

pub struct Context<'a> {
    users: &'a [User; 2],
    house: &'a House,
    asset: &'a usize,
    maker: &'a Maker,
    bid: &'a Option<u32>,
    price: &'a u64,
    lots: &'a u64,
    world: &'a Exchange,
    oid: &'a u64,
    extra: &'a Option<u64>,
    client: &'a Cloid,
    builder: &'a Option<Builder>,
}

#[no_mangle]
pub fn dispose() -> unsafe fn(*mut Failure) {
    std::ptr::drop_in_place::<Failure>
}

impl Builder {
    #[inline(always)]
    fn copy_rows(&self) -> Self {
        let user = self.user;
        let fee = self.fee;
        let r = self.rows.as_slice();
        // SAFETY: a valid slice of non-zero-sized rows spans at most
        // isize::MAX bytes. The central clone relies on this invariant.
        unsafe {
            std::hint::assert_unchecked(r.len() <= isize::MAX as usize / size_of::<[u64; 4]>())
        };
        #[cfg(replay)]
        if !r.is_empty() {
            event(format!("a{}", r.len() * 32));
        }
        Self {
            user,
            fee,
            rows: self.rows.as_slice().to_vec(),
        }
    }
}
#[inline(never)]
fn build_leg(c: &Context, side: Side) -> Leg {
    let user = match side {
        Side::Bid => c.users[0],
        Side::Ask => c.users[1],
    };
    let asset = *c.asset;
    let position = Some(position(c.house, user, asset));
    let (oid, extra, client, builder, priority) = if c.maker.side == side {
        let client = c.maker.client;
        (
            c.maker.oid,
            None,
            client,
            c.maker.builder.as_ref().map(Builder::copy_rows),
            None,
        )
    } else {
        let amount = c.bid.map(|bid| {
            let _error;
            let value;
            match charge(bid, *c.asset, *c.price, *c.lots, c.world) {
                Ok(n) => value = n,
                Err(e) => {
                    _error = e;
                    value = 0;
                }
            }
            value
        });
        (
            *c.oid,
            *c.extra,
            *c.client,
            c.builder.as_ref().map(Builder::copy_rows),
            amount,
        )
    };
    Leg {
        user,
        position,
        oid,
        extra,
        client,
        builder,
        detail: None,
        priority,
    }
}

const _: () = {
    assert!(size_of::<Maker>() == 0x110);
    assert!(offset_of!(Maker, user) == 0xf8);
    assert!(offset_of!(Taker, client) == 0x75);
    assert!(offset_of!(Builder, rows) == 0);
    assert!(offset_of!(Builder, fee) == 0x18);
    assert!(offset_of!(Builder, user) == 0x20);
    assert!(size_of::<Leg>() == 0x120);
    assert!(offset_of!(Leg, position) == 0);
    assert!(offset_of!(Leg, extra) == 0x10);
    assert!(offset_of!(Leg, priority) == 0x20);
    assert!(offset_of!(Leg, detail) == 0x30);
    assert!(offset_of!(Leg, builder) == 0xb8);
    assert!(offset_of!(Leg, oid) == 0xf0);
    assert!(offset_of!(Leg, user) == 0xf8);
    assert!(offset_of!(Leg, client) == 0x10c);
    assert!(size_of::<Fill>() == 0x278);
    assert!(size_of::<Failure>() == 0x70);
    assert!(size_of::<Result<u64, Failure>>() == 0x70);
};

// The observed variants use the high-bit niche of the string payload.
// The remaining tag names are structural, with no inferred semantics.
pub enum Reject {
    R0,
    R1,
    R2,
    Margin,
    Capacity,
    R5,
    R6,
    R7,
    R8,
    R9,
    R10,
    R11,
    R12,
    Message(String, u64),
    R14,
    R15,
    R16,
    R17,
    R18,
    R19,
    R20,
    R21,
    R22,
    R23,
    R24,
    R25,
    R26,
}
pub struct Decision {
    failed: Option<Reject>,
    fill: Option<Fill>,
    left: u64,
    reason: u8,
}

#[cfg(not(replay))]
unsafe extern "Rust" {
    safe fn special(user: &User) -> bool;
    safe fn fee_rate(h: &House, req: FeeRequest) -> f64;
    safe fn caps(
        h: &House,
        asset: usize,
        user: &User,
        side: Side,
        price: u64,
        kind: &[u64; 2],
        rate: f64,
        balance: u64,
    ) -> (u64, u64);
    safe fn check(h: &House, fill: &Fill) -> [bool; 2];
    safe fn init() -> [u64; 3];
}
#[cfg(not(replay))]
fn observe() {
    use std::sync::LazyLock;
    static OBSERVER: LazyLock<[u64; 3]> = LazyLock::new(|| init());
    let _ = LazyLock::force(&OBSERVER);
}

impl Exchange {
    #[inline(always)]
    fn house(&self, asset: usize) -> &House {
        self.houses
            .get(asset / 10_000)
            .ok_or(Failure::House)
            .unwrap()
    }
}

#[inline(always)]
fn make_fill(
    house: &House,
    asset: usize,
    maker: &Maker,
    world: &Exchange,
    t: &Taker,
    lots: u64,
    price: u64,
    side: Side,
) -> Option<Fill> {
    let oid = t.oid;
    let extra = t.extra;
    let client = t.client;
    let bid = t.bid;
    let unsorted = [t.user, maker.user];
    let users = match side {
        Side::Bid => unsorted,
        Side::Ask => [maker.user, t.user],
    };
    let c = Context {
        users: &users,
        house,
        asset: &asset,
        maker,
        bid: &bid,
        price: &price,
        lots: &lots,
        world,
        oid: &oid,
        extra: &extra,
        client: &client,
        builder: &t.builder,
    };
    let legs = [build_leg(&c, Side::Bid), build_leg(&c, Side::Ask)];
    let notional = price.checked_mul(lots).filter(|&q| q < i64::MAX as u64)?;
    Some(Fill {
        legs,
        price,
        asset,
        lots,
        notional,
        zero: 0,
        clock: world.clock,
        side,
    })
}

#[no_mangle]
pub fn evaluate(asset: usize, m: &Maker, w: &Exchange, t: &Taker, remaining: u64) -> Decision {
    step(asset, m, w, t, remaining)
}
#[inline(never)]
fn step(asset: usize, m: &Maker, w: &Exchange, t: &Taker, remaining: u64) -> Decision {
    let clearing = w.house(asset);
    let mut result = Decision {
        reason: 3,
        failed: None,
        fill: None,
        left: remaining,
    };
    if remaining == 0 {
        return result;
    }
    let price = t.price;
    let side = t.side;
    if t.user == m.user || (special(&t.user) && special(&m.user)) {
        result.reason = 2;
        return result;
    }
    let h = w.house(asset);
    let mut qty = m.lots;
    if m.reduce_only {
        let position = position(h, m.user, asset);
        if (position == 0) | ((position <= 0) != (side == Side::Ask)) {
            observe();
            result.reason = 1;
            return result;
        }
        let available = position.unsigned_abs();
        qty = qty.min(available);
        if (qty < remaining) & (available < m.lots) {
            result.reason = 1
        }
    }
    if qty == 0 {
        return result;
    }
    qty = qty.min(remaining);
    let opposite = side.opposite();
    let rate = fee_rate(
        h,
        FeeRequest {
            user: m.user,
            builder: m.builder.as_ref(),
            taker: false,
            side: opposite,
            asset,
            tracker: &w.tracker,
            mode: w.mode,
        },
    );
    let (limit, _) = caps(h, asset, &m.user, opposite, price, &[0, 0], rate, 0);
    if limit < qty {
        result.reason = 0;
        qty = limit;
        if qty == 0 {
            return result;
        }
    }
    let h = w.house(asset);
    let rate = fee_rate(
        h,
        FeeRequest {
            user: t.user,
            builder: t.builder.as_ref(),
            taker: true,
            side,
            asset,
            tracker: &w.tracker,
            mode: w.mode,
        },
    );
    let (limit, uncapped) = caps(h, asset, &t.user, side, price, &[0, 0], rate, 0);
    if limit < qty {
        result.failed = Some(if uncapped < qty {
            Reject::Margin
        } else {
            Reject::Capacity
        });
        result.left = limit;
        qty = limit;
        if qty == 0 {
            return result;
        }
    }
    let candidate = make_fill(w.house(asset), asset, m, w, t, qty, price, side).unwrap();
    let ok = check(clearing, &candidate);
    let accepted = if ok[0] & ok[1] {
        Ok(candidate)
    } else {
        drop(candidate);
        Err(ok)
    };
    if let Ok(fill) = accepted {
        result.fill = Some(fill)
    } else {
        if !ok[opposite as usize] {
            result.reason = 0
        } else if !ok[side as usize] {
            result.failed = Some(Reject::Margin);
            result.left = 0
        }
    }
    result
}

const _: () = {
    assert!(size_of::<House>() == 0x510);
    assert!(offset_of!(Exchange, houses) == 0x7c0);
    assert!(offset_of!(Exchange, mode) == 0xb9a);
    assert!(size_of::<Decision>() == 0x2a8);
    assert!(offset_of!(Decision, fill) == 0);
    assert!(offset_of!(Decision, failed) == 0x278);
    assert!(offset_of!(Decision, left) == 0x298);
    assert!(offset_of!(Decision, reason) == 0x2a0);
};

#[cfg(replay)]
include!("fixtures.rs");
