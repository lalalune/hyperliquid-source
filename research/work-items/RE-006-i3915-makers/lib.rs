// SPDX-License-Identifier: MIT
//! RE-006 #3915, Linux #115. Per-maker decision and fill-side construction.
#![allow(dead_code)]
use std::{
    cell::UnsafeCell,
    mem::{offset_of, size_of},
    sync::LazyLock,
};
#[cfg(not(test))]
mod allocator;
#[cfg(test)]
mod fixture;
#[cfg(test)]
use fixture::*;
type Address = [u8; 20];
type Client = Option<[u8; 16]>;

impl Clone for Builder {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            user: self.user,
            fee: self.fee,
            legs: self.legs.clone(),
        }
    }
}
#[repr(C)]
pub struct Builder {
    pub legs: Vec<[u64; 4]>,
    pub fee: u64,
    pub user: Address,
}
#[repr(C)]
pub struct Maker {
    prefix: [u64; 15],
    pub builder: Option<Builder>,
    terms: [u64; 2],
    pub reduce: bool,
    pub client: Client,
    pub side: Side,
    flags: [u8; 13],
    pub lots: u64,
    other: u64,
    pub oid: u64,
    pub user: Address,
}
#[repr(C)]
pub struct Taker {
    pub meta: Option<u64>,
    pub builder: Option<Builder>,
    pub bid: Option<u32>,
    pub price: u64,
    pub oid: u64,
    pub user: Address,
    pub side: Side,
    pub client: Client,
}
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Side {
    Bid,
    Ask,
}
impl Side {
    fn flip(self) -> Self {
        if self == Self::Bid {
            Self::Ask
        } else {
            Self::Bid
        }
    }
}
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
#[repr(C)]
pub struct Extra {
    // Only None is constructed here. The payload models observed drop offsets.
    tag: Kind,
    header: [u64; 4],
    rows: UnsafeCell<Option<Vec<[u64; 4]>>>,
    tail: [u64; 9],
}

pub struct Participant {
    pub user: Address,
    pub position: Option<i64>,
    pub oid: u64,
    pub meta: Option<u64>,
    pub client: Client,
    pub builder: Option<Builder>,
    pub extra: Option<Extra>,
    pub priority: Option<u64>,
}
#[repr(C)]
pub struct Pair<T>([T; 2]);
#[repr(C)]
pub struct Fill {
    pub sides: Pair<Participant>,
    pub price: u64,
    pub asset: usize,
    pub lots: u64,
    pub notional: u64,
    pub other: u64,
    pub time: [u32; 3],
    pub taker: Side,
}
// Only Margin and Capacity are constructed. The other names are layout
// parameters, chosen to test the observed option and status discriminants.
pub enum OrderError {
    E0,
    E1,
    E2,
    Margin,
    Capacity,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    Text(String, u64),
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
}
pub struct ResultRow {
    pub reason: u8,
    pub reject: Option<OrderError>,
    pub fill: Option<Fill>,
    pub remaining: u64,
}
#[repr(C)]
pub struct Clearing {
    before: [u64; 11],
    pub quote: u64,
    after: [u64; 150],
}
#[repr(C)]
pub struct Token {
    before: [u64; 9],
    size_decimals: u8,
    wei_decimals: u8,
    after: [u8; 0x10e],
}
impl Token {
    #[inline(never)]
    fn scale(&self) -> u64 {
        10u64.pow((self.wei_decimals - self.size_decimals) as u32)
    }
}
#[repr(C)]
pub struct Spot {
    first: [u64; 3],
    tokens: Vec<Token>,
    rest: [u64; 75],
    prices: Prices,
}
#[repr(C)]
pub struct World<const N: usize> {
    head: [u64; 11],
    depth: u64,
    pub time: [u32; 3],
    clock_tail: u32,
    spare: [u64; 2],
    pub special: Option<usize>,
    pub spot: Spot,
    reserved: [u8; N],
    pub dexes: Vec<Clearing>,
    pub tracker: [u8; 0x3c2],
    pub mode: u8,
}
pub type Small = World<{ 0x7c0 - 0x338 }>;
pub type Large = World<{ 0x1330 - 0x338 }>;
pub enum Prices {
    Ring(std::collections::VecDeque<(usize, u64)>),
    Tree(std::collections::BTreeMap<usize, u64>),
}
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    // Preserve the alignment, size, destructor and status codes in this slice.
    // Other variants are not a reconstruction of the node-wide error type.
    General = 0,
    Message(String) = 62,
    Conversion = 0x6d,
    Rate = 0xb6,
    Missing = 0x10a,
    Product = 0x154,
    UnknownDex = 0x156,
    Detail(u64, Box<dyn std::error::Error + Send + Sync>) = 0x160,
    Last([u128; 6]) = 0x1a1,
}
#[repr(C)]
pub struct Fee<'a> {
    builder: Option<&'a Builder>,
    asset: usize,
    tracker: &'a [u8; 0x3c2],
    user: Address,
    mode: u8,
    taker: bool,
    side: Side,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn position(c: &Clearing, user: Address, asset: usize) -> i64;
    safe fn reserved(user: &Address) -> bool;
    safe fn fee(c: &Clearing, arg: Fee<'_>) -> f64;
    safe fn limits(
        c: &Clearing,
        asset: usize,
        user: &Address,
        side: Side,
        price: u64,
        kind: &[u64; 2],
        rate: f64,
        flags: u64,
    ) -> (u64, u64);
    safe fn margins(c: &Clearing, fill: &Fill) -> [bool; 2];
    safe fn initialize() -> [u64; 3];
    safe fn spot_price(spot: &Spot, token: usize) -> u64;
    safe fn spot_quote(spot: &Spot, token: u64, amount: u64) -> u64;
}
static ONCE: LazyLock<[u64; 3]> = LazyLock::new(|| initialize());
impl<const N: usize> World<N> {
    #[inline(always)]
    fn dex(&self, asset: usize) -> &Clearing {
        self.dexes
            .get(asset / 10000)
            .ok_or(Error::UnknownDex)
            .unwrap()
    }
}
mod priority {
    use super::*;
    #[inline(never)]
    pub(crate) fn priority<const N: usize>(
        bid: u32,
        asset: usize,
        price: u64,
        lots: u64,
        w: &World<N>,
    ) -> Result<u64, Error> {
        let hype = w.special.ok_or(Error::Missing)?;
        let h = match &w.spot.prices {
            Prices::Tree(m) => m.get(&hype),
            Prices::Ring(q) => q
                .binary_search_by_key(&hype, |p| p.0)
                .ok()
                .and_then(|i| q.get(i))
                .map(|p| &p.1),
        }
        .copied()
        .unwrap_or_else(|| spot_price(&w.spot, hype));
        let dex = w.dex(asset);
        let notional = checked_notional(price, lots).ok_or(Error::Product)?;
        let input = (notional <= u64::MAX / 10000)
            .then_some(notional.wrapping_mul(100))
            .ok_or(Error::Conversion)?;
        let quote = spot_quote(&w.spot, dex.quote, input);
        let num = u128::from(quote) * u128::from(w.spot.tokens.get(hype).unwrap().scale());
        let wei = u64::try_from(num.div_ceil(u128::from(h))).map_err(|_| Error::Rate)?;
        let fraction = f64::from(bid) / 100_000_000.;
        if fraction > 1.01 {
            return Err(Error::Rate);
        }
        let rounded = (fraction * wei as f64).ceil();
        Ok(if rounded == f64::INFINITY {
            0
        } else {
            rounded.min(u64::MAX as f64) as u64
        })
    }
}
#[inline(always)]
fn checked_notional(price: u64, lots: u64) -> Option<u64> {
    price.checked_mul(lots).filter(|v| *v < i64::MAX as u64)
}

struct Context<'a, const N: usize> {
    users: &'a Pair<Address>,
    dex: &'a Clearing,
    asset: &'a usize,
    maker: &'a Maker,
    bid: &'a Option<u32>,
    price: &'a u64,
    lots: &'a u64,
    world: &'a World<N>,
    oid: &'a u64,
    meta: &'a Option<u64>,
    client: &'a Client,
    builder: &'a Option<Builder>,
}
impl<const N: usize> Context<'_, N> {
    #[inline(never)]
    fn participant(&self, side: Side) -> Participant {
        let user = match side {
            Side::Bid => self.users.0[0],
            Side::Ask => self.users.0[1],
        };
        let asset = *self.asset;
        let position = Some(position(self.dex, user, asset));
        let (oid, meta, client, builder, priority) = if self.maker.side == side {
            let client = self.maker.client;
            (
                self.maker.oid,
                None,
                client,
                self.maker.builder.clone(),
                None,
            )
        } else {
            // A present bid with a calculation error means Some(0).
            let charge = self.bid.map(|b| {
                let _error: Error;
                let val;
                match priority::priority(b, *self.asset, *self.price, *self.lots, self.world) {
                    Ok(v) => val = v,
                    Err(e) => {
                        _error = e;
                        val = 0
                    }
                }
                val
            });
            (
                *self.oid,
                *self.meta,
                *self.client,
                self.builder.clone(),
                charge,
            )
        };
        Participant {
            user,
            position,
            oid,
            meta,
            client,
            builder,
            extra: None,
            priority,
        }
    }
}
#[inline(always)]
fn step<const N: usize>(asset: usize, m: &Maker, w: &World<N>, t: &Taker, rem: u64) -> ResultRow {
    let dex = w.dex(asset);
    // Reason 3 is the initial result, including the zero-remaining path.
    let mut out = ResultRow {
        reason: 3,
        reject: None,
        fill: None,
        remaining: rem,
    };
    if rem == 0 {
        return out;
    }
    let same = t.user == m.user;
    let price = t.price;
    let side = t.side;
    if same || reserved(&t.user) && reserved(&m.user) {
        out.reason = 2;
        return out;
    }
    let d = w.dex(asset);
    let mut lots = m.lots;
    if m.reduce {
        let pos = position(d, m.user, asset);
        if (pos == 0) | ((pos <= 0) != (side == Side::Ask)) {
            LazyLock::force(&ONCE);
            out.reason = 1;
            return out;
        }
        lots = lots.min(pos.unsigned_abs());
        if (lots < rem) & (pos.unsigned_abs() < m.lots) {
            out.reason = 1
        }
    }
    if lots == 0 {
        return out;
    }
    lots = lots.min(rem);
    let rate = fee(
        d,
        Fee {
            user: m.user,
            taker: false,
            builder: m.builder.as_ref(),
            mode: w.mode,
            side: side.flip(),
            asset,
            tracker: &w.tracker,
        },
    );
    let (max, _) = limits(d, asset, &m.user, side.flip(), price, &[0, 0], rate, 0);
    if max < lots {
        out.reason = 0;
        lots = max;
        if lots == 0 {
            return out;
        }
    }
    let d = w.dex(asset);
    let rate = fee(
        d,
        Fee {
            user: t.user,
            taker: true,
            builder: t.builder.as_ref(),
            mode: w.mode,
            side,
            asset,
            tracker: &w.tracker,
        },
    );
    let (max, other) = limits(d, asset, &t.user, side, price, &[0, 0], rate, 0);
    // The second cap selects the error. A partial fill can retain it.
    if max < lots {
        out.reject = Some(if other < lots {
            OrderError::Margin
        } else {
            OrderError::Capacity
        });
        out.remaining = max;
        lots = max;
        if lots == 0 {
            return out;
        }
    }
    let d = w.dex(asset);
    let oid = t.oid;
    let meta = t.meta;
    let client = t.client;
    let bid = t.bid;
    let users = [t.user, m.user];
    let users = Pair(if side == Side::Ask {
        [m.user, t.user]
    } else {
        users
    });
    let ctx = Context {
        users: &users,
        dex: d,
        asset: &asset,
        maker: m,
        bid: &bid,
        price: &price,
        lots: &lots,
        world: w,
        oid: &oid,
        meta: &meta,
        client: &client,
        builder: &t.builder,
    };
    // Constructor order is independent of the taker direction.
    let left = ctx.participant(Side::Bid);
    let right = ctx.participant(Side::Ask);
    let sides = Pair([left, right]);
    let fill = make_fill(sides, price, asset, lots, w.time, side).unwrap();
    match check_fill(fill, dex) {
        Ok(f) => out.fill = Some(f),
        Err(valid) => {
            let (m_ok, t_ok) = match side {
                Side::Bid => (valid[1], valid[0]),
                Side::Ask => (valid[0], valid[1]),
            };
            // Maker failure takes precedence and preserves a prior taker cap.
            if !m_ok {
                out.reason = 0
            } else if !t_ok {
                out.reject = Some(OrderError::Margin);
                out.remaining = 0
            }
        }
    }
    out
}
#[inline(always)]
fn make_fill(
    sides: Pair<Participant>,
    price: u64,
    asset: usize,
    lots: u64,
    time: [u32; 3],
    taker: Side,
) -> Option<Fill> {
    let notional = checked_notional(price, lots)?;
    Some(Fill {
        sides,
        price,
        asset,
        lots,
        notional,
        other: 0,
        time,
        taker,
    })
}
#[inline(always)]
fn check_fill(fill: Fill, dex: &Clearing) -> Result<Fill, [bool; 2]> {
    let valid = margins(dex, &fill);
    if valid[0] && valid[1] {
        Ok(fill)
    } else {
        Err(valid)
    }
}
#[inline(never)]
fn maker(asset: usize, m: &Maker, w: &Small, t: &Taker, rem: u64) -> ResultRow {
    step(asset, m, w, t, rem)
}
#[inline(never)]
fn maker_large(asset: usize, m: &Maker, w: &Large, t: &Taker, rem: u64) -> ResultRow {
    step(asset, m, w, t, rem)
}

#[no_mangle]
pub fn small(asset: usize, m: &Maker, w: &Small, t: &Taker, rem: u64) -> ResultRow {
    maker(asset, m, w, t, rem)
}
#[no_mangle]
pub fn large(asset: usize, m: &Maker, w: &Large, t: &Taker, rem: u64) -> ResultRow {
    maker_large(asset, m, w, t, rem)
}

const _: () = {
    macro_rules! layout {
        ($t:ty, $size:expr, $($f:ident=$n:expr),*) => {
            assert!(size_of::<$t>() == $size);
            $(assert!(offset_of!($t,$f)==$n);)*
        };
    }
    layout!(
        ResultRow,
        0x2a8,
        fill = 0,
        reject = 0x278,
        remaining = 0x298,
        reason = 0x2a0
    );
    layout!(
        Participant,
        0x120,
        user = 0xf8,
        position = 0,
        oid = 0xf0,
        meta = 0x10,
        client = 0x10c,
        builder = 0xb8,
        extra = 0x30,
        priority = 0x20
    );
    layout!(
        Fill,
        0x278,
        sides = 0,
        price = 0x240,
        asset = 0x248,
        lots = 0x250,
        notional = 0x258,
        other = 0x260,
        time = 0x268,
        taker = 0x274
    );
    layout!(
        Small,
        0xba0,
        time = 0x60,
        special = 0x80,
        spot = 0x90,
        dexes = 0x7c0,
        tracker = 0x7d8,
        mode = 0xb9a
    );
    layout!(
        Large,
        0x1710,
        time = 0x60,
        special = 0x80,
        spot = 0x90,
        dexes = 0x1330,
        tracker = 0x1348,
        mode = 0x170a
    );
    layout!(Spot, 0x2a8, tokens = 0x18, prices = 0x288);
    layout!(Token, 0x158, size_decimals = 0x48, wei_decimals = 0x49);
    layout!(
        Maker,
        0x110,
        builder = 0x78,
        reduce = 0xc0,
        client = 0xc1,
        side = 0xd2,
        lots = 0xe0,
        oid = 0xf0,
        user = 0xf8
    );
    layout!(
        Taker,
        0x88,
        meta = 0,
        builder = 0x10,
        bid = 0x48,
        price = 0x50,
        oid = 0x58,
        user = 0x60,
        side = 0x74,
        client = 0x75
    );
    layout!(Builder, 0x38, fee = 0x18, user = 0x20, legs = 0);
    layout!(
        Fee,
        0x30,
        builder = 0,
        asset = 8,
        tracker = 0x10,
        user = 0x18,
        mode = 0x2c,
        taker = 0x2d,
        side = 0x2e
    );
    layout!(Clearing, 0x510, quote = 0x58);
    layout!(Result<u64,Error>,0x70,);
    layout!(
        Context<'static, 0>,
        0x60,
        users = 0,
        dex = 8,
        asset = 0x10,
        maker = 0x18,
        bid = 0x20,
        price = 0x28,
        lots = 0x30,
        world = 0x38,
        oid = 0x40,
        meta = 0x48,
        client = 0x50,
        builder = 0x58
    );
};

#[cfg(test)]
fn main() {
    fixture::run()
}
