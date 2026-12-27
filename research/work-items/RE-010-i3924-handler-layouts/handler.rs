// SPDX-License-Identifier: MIT
//! Unlinked node #115 arm-89 code-generation probe. The helper declarations
//! describe observed call shapes only. Never link or execute this object.
#![allow(dead_code)]
mod allocator;
mod err;
use err::L1Err as Error;

const EXTRA: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct Context {
    before_spot: [u8; 0x90],
    spot: Vec<[u64; 4]>,
    pre: [u8; 0x7c0 - 0x90 - 24 + EXTRA],
    dexes: Vec<Dex>,
    rest: [u8; 0xa71 - 0x7c0 - 24],
    enabled: bool,
}
#[repr(C)]
pub struct Dex {
    rows: Vec<[u8; 32]>,
    pre: [u8; 0x50 - 24],
    index: usize,
    other: [u8; 0x510 - 0x58],
}
#[repr(C)]
pub struct Action {
    retreat: Retreat,
    size: String,
    activation: Option<String>,
    asset: u32,
    buy: bool,
    reduce: bool,
}
#[repr(u64)]
#[derive(Clone)]
pub enum Retreat {
    Percent(String),
    Price(String),
}
impl Clone for Action {
    #[cfg_attr(central, inline(always))]
    #[cfg_attr(not(central), inline(never))]
    fn clone(&self) -> Self {
        let asset = self.asset;
        let buy = self.buy;
        let size = self.size[..].to_owned();
        let reduce = self.reduce;
        let retreat = self.retreat.clone();
        let activation = self.activation.as_ref().map(|s| s[..].to_owned());
        Action {
            retreat,
            size,
            activation,
            asset,
            buy,
            reduce,
        }
    }
}
#[repr(u8)]
pub enum Response {
    Pad([u128; 7]),
    Success(u64) = 6,
    Last = 14,
}
#[repr(u8)]
pub enum Asset {
    Perp(usize),
    Spot(usize),
}
#[repr(C)]
pub struct Order {
    kind: u64,
    value: u64,
    index: usize,
    lots: u64,
    active: u64,
    sell: bool,
    reduce: bool,
}
type User = [u8; 20];
type Decimal = [u32; 4];
// The target helpers have Rust calling conventions. Their implementations
// are deliberately absent. No binary addresses or function pointers from
// the node are supplied to rustc.
extern "Rust" {
    fn resolve(a: u32, dexes: &Vec<Dex>, spot: &Vec<[u64; 4]>) -> Result<Asset, Error>;
    fn quantity(text: String) -> Result<u64, Error>;
    fn activation(d: &Dex, index: usize, text: String) -> Result<u64, Error>;
    fn percent(text: &str) -> Result<u64, Error>;
    fn decimal(text: &str) -> Result<Decimal, Error>;
    fn precision(d: &Dex, index: usize) -> u8;
    fn price(d: Decimal, p: u8) -> Result<u64, Error>;
    fn continuation(ctx: &mut Context, user: &User, order: Order) -> Result<u64, Error>;
}
fn limit(text: &str) -> Result<(), Error> {
    if text.len() > 100 {
        return Err(Error::TooMany(text.len()));
    }
    Ok(())
}
#[inline(never)]
pub fn trailing(action: &Action, user: &User, ctx: &mut Context) -> Result<Response, Error> {
    if !ctx.enabled {
        return Err(Error::Disabled);
    }
    let order = prepare(action.clone(), ctx)?;
    unsafe { continuation(ctx, user, order) }.map(Response::Success)
}
#[inline(always)]
fn prepare(action: Action, ctx: &Context) -> Result<Order, Error> {
    let Action {
        asset,
        buy,
        size,
        reduce,
        retreat,
        activation: active,
    } = action;
    let index = match unsafe { resolve(asset, &ctx.dexes, &ctx.spot) }? {
        Asset::Perp(i) => i,
        Asset::Spot(_) => return Err(Error::PerpOnly("Placing trailing stop orders")),
    };
    let row = index / 10_000;
    let dex = ctx.dexes.get(row).ok_or(Error::NoDex)?;
    limit(&size)?;
    let raw = unsafe { quantity(size) }?;
    let market = if row == dex.index {
        dex.rows.get(index - row * 10_000)
    } else {
        None
    }
    .unwrap();
    let digits = 8u8.checked_sub(market[0x1d]).ok_or(Error::NoLimit)?;
    let scale = 10u64.pow(digits as u32);
    if raw % scale != 0 {
        return Err(Error::NoLimit);
    }
    if raw < scale {
        return Err(Error::ZeroSize);
    }
    let lots = raw / scale;
    let active = if let Some(s) = active {
        unsafe { activation(dex, index, s) }?
    } else {
        0
    };
    let (kind, value) = match retreat {
        Retreat::Percent(s) => {
            limit(&s)?;
            let n = unsafe { percent(&s) }?;
            if !(1..=50_000).contains(&n) {
                return Err(Error::BadPercent);
            }
            (0, n)
        }
        Retreat::Price(s) => {
            limit(&s)?;
            let dec = unsafe { decimal(&s) }?;
            (1, unsafe { price(dec, precision(dex, index)) }?)
        }
    };
    let order = Order {
        kind,
        value,
        index,
        lots,
        active,
        sell: !buy,
        reduce,
    };
    Ok(order)
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Action>() == 88);
    assert!(size_of::<Order>() == 48);
    assert!(size_of::<Error>() == 112);
    assert!(size_of::<Dex>() == 0x510);
    assert!(offset_of!(Context, dexes) == 0x7c0 + EXTRA);
    assert!(offset_of!(Context, enabled) == 0xa71 + EXTRA);
    assert!(offset_of!(Dex, index) == 0x50);
    assert!(offset_of!(Order, sell) == 0x28);
    assert!(offset_of!(Action, asset) == 0x50);
    assert!(offset_of!(Action, size) == 0x20);
    assert!(offset_of!(Action, activation) == 0x38);
};
fn main() {
    std::hint::black_box(trailing as fn(&Action, &User, &mut Context) -> Result<Response, Error>);
}
