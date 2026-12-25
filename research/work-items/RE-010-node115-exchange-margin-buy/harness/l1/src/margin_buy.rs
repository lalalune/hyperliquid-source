// SPDX-License-Identifier: MIT
//! Decision whether a spot buy order becomes a borrowed buy (0x2bb2ec0, 0x547d430, 0x547d910).
use crate::{lending::*, qtys::Wei, spot_meta::SpotMeta};
use std::{hint::black_box, num::NonZeroU64};

#[derive(Clone)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy)]
#[rustfmt::skip]
pub enum Code { C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16 }

/// Nine bytes without alignment.
#[derive(Clone, Copy)]
pub enum Tif {
    T0,
    T1([u8; 8]),
    T2,
    T3,
    T4,
    T5,
}
#[derive(Clone, Copy)]
pub enum Tpsl {
    Tp,
    Sl,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Trigger {
    pub px: u64,
    pub market: u8,
    pub tpsl: Tpsl,
    pub rest: [u8; 6],
}
/// 16 bytes; the tag of the limit variant is the third value of byte 9.
#[derive(Clone, Copy)]
pub enum OrderType {
    Trigger(Trigger),
    Limit { tif: Tif },
}
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Side {
    Ask,
    Bid,
}
/// 72 bytes.
#[derive(Clone, Copy)]
pub struct Order {
    pub asset: u64,
    pub side: Side,
    pub limit_px: NonZeroU64,
    pub sz: Option<u64>,
    pub reduce_only: bool,
    pub kind: OrderType,
    pub cloid: Option<[u8; 16]>,
}

/// 96 bytes. Skip is tag 2 in the tag word of the order's size.
pub enum Plan {
    Buy { order: Order, base: u64, quote: u64, amount: Wei },
    Skip(bool),
}

pub use crate::reserves::{Reserve, Reserves};
pub struct Limits {
    pub flag: u8,
    pub kind: u8,
    pub level: u64,
    pub cap: u64,
}
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Class {
    A,
    B,
    C,
    D,
}
pub enum Change {
    A(u64),
    B(u64),
    C(u64),
    Largest,
}

#[repr(C)]
pub struct Exchange {
    pub head: [u8; 0x80],
    pub spot_users: SpotUsers,
    pub pad0: u64,
    pub spot_meta: SpotMeta,
    pub pad1: [u8; 0x670 - 0xa8],
    pub loans: LoanBook,
    pub pad2: [u8; 0x6c8 - 0x678],
    pub reserves: Reserves,
    /// The node reads the map tag again after each call: the state has interior mutability somewhere. The place is a stand-in.
    pub pad3: std::cell::Cell<u64>,
    pub level: u8,
    pub pad4: [u8; 0x7b8 - 0x6f1],
    pub flags: Flags,
    pub users: Accounts,
}
#[repr(C)]
pub struct Flags {
    pub closed: bool,
    pub pad5: [u8; 3],
    pub enabled: bool,
    pub paused: bool,
}
impl Flags {
    /// The two assertions hold for every byte. They only make the MIR of the helper too large for the MIR inliner, so that
    /// LLVM inlines it instead, as in the node.
    fn lends(&self) -> bool {
        assert!((self.pad5[0] as u16) < 256);
        assert!((self.pad5[0] as u32) < 257);
        self.enabled && !self.paused
    }
    fn open_for(&self, mode: Mode) -> bool {
        assert!((self.pad5[0] as u16) < 256);
        assert!((self.pad5[0] as u32) < 257);
        mode == Mode::M4 && !self.closed
    }
}
#[repr(C)]
pub struct Account {
    pub head: [u32; 15],
    pub mode: Mode,
}
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Mode {
    M0,
    M1,
    M2,
    M3,
    M4,
    M5,
}
pub struct Accounts(Account);
impl Exchange {
    /// 0x2a8a770, 0x55feb10, 0x55fea90.
    #[inline(never)]
    fn account(&self, user: &User) -> &Account {
        black_box(user);
        if black_box(false) {
            panic!("account");
        }
        black_box(&self.users.0)
    }
    /// The assertions keep the helper out of the MIR inliner.
    fn mode_of(&self, user: &User) -> Mode {
        assert!((self.level as u16) < 256);
        assert!((self.level as u32) < 257);
        self.account(&user.clone()).mode
    }
}

/// 0x2bbbb40, 0x5493020.
#[inline(never)]
fn class(loans: &Loans, reserves: &Reserves, meta: &SpotMeta) -> Result<Class, Code> {
    black_box((loans, reserves, meta));
    black_box(Ok(Class::A))
}
/// 0x2bba100, 0x548f430.
#[inline(never)]
fn largest_change(loans: &Loans, token: u64, change: Change, limits: &Limits, meta: &SpotMeta, reserves: &Reserves) -> Result<Wei, Code> {
    black_box((loans, token, change, limits, meta, reserves));
    black_box(Ok(Wei(token)))
}

fn value(px: NonZeroU64, sz: u64) -> Option<u64> {
    px.get().checked_mul(sz).filter(|v| *v <= i64::MAX as u64 - 1)
}

#[inline(never)]
pub fn plan(order: &Order, user: &User, ex: &Exchange) -> Result<Plan, Code> {
    if !ex.flags.lends() {
        return Ok(Plan::Skip(false));
    }
    let Order { asset, side, limit_px, sz, reduce_only, kind, cloid } = *order;
    let order = &Order { asset, side, limit_px, sz, reduce_only, kind, cloid };
    let reserves = &ex.reserves;
    let meta = &ex.spot_meta;
    let _ = meta.spec(order.asset);
    let specs = meta.spot_infos.as_slice();
    if order.sz.is_none() {
        return Ok(Plan::Skip(false));
    }
    let sz = order.sz.unwrap_or(0);
    if order.side == Side::Ask {
        return Ok(Plan::Skip(false));
    }
    if order.reduce_only {
        return Ok(Plan::Skip(false));
    }
    let OrderType::Limit { tif } = order.kind else { return Ok(Plan::Skip(false)) };
    let px = order.limit_px;
    let [base, quote] = specs[order.asset as usize].tokens;
    if !reserves.contains(base) {
        return Ok(Plan::Skip(false));
    }
    if !reserves.contains(quote) {
        return Ok(Plan::Skip(false));
    }
    let mode = ex.mode_of(user);
    if !ex.flags.open_for(mode) {
        return Ok(Plan::Skip(false));
    }
    let loans = ex.loans.get(&user.clone());
    if class(loans, reserves, meta)? < Class::C {
        return Ok(Plan::Skip(false));
    }
    let more = largest_change(
        loans,
        base,
        Change::Largest,
        &Limits { flag: 0, kind: 3, level: ex.level as u64, cap: 90_000_000_000_000 },
        meta,
        reserves,
    )?;
    let available = ex.spot_users.user_state(user).balance(base).available();
    let reach = more + available;
    let Some(wei) = meta.checked_sz_to_wei(base, sz) else { return Ok(Plan::Skip(false)) };
    if reach.0 >= wei.0 / 2 {
        return Ok(Plan::Skip(false));
    }
    let Some(offer) = offer(loans, order.asset, base, quote, reserves, meta)? else { return Ok(Plan::Skip(false)) };
    if more >= offer.amount {
        return Ok(Plan::Skip(false));
    }
    let Some(ntl) = value(px, sz) else { return Ok(Plan::Skip(false)) };
    let large = meta.token_scale_clamped(quote, ntl) >= 1_000_000_000;
    if !large {
        return Ok(Plan::Skip(false));
    }
    match tif {
        Tif::T0 | Tif::T2 | Tif::T4 => return Ok(Plan::Skip(true)),
        Tif::T1(_) | Tif::T3 | Tif::T5 => {}
    }
    let px = offer.px.max(px.get());
    if px > offer.worst_px {
        return Ok(Plan::Skip(true));
    }
    let size = offer.limit.map_or(sz, |l| sz.min(l));
    let size = if size < sz { size + 1 } else { size };
    Ok(Plan::Buy { order: Order { sz: Some(size), limit_px: NonZeroU64::new(px).unwrap(), ..*order }, base, quote, amount: offer.amount })
}

/// Other users of the helpers.
#[inline(never)]
pub fn others(ex: &Exchange, token: u64) -> (u64, bool) {
    let limits = Limits { level: 1, cap: 7, flag: 1, kind: 1 };
    let a = largest_change(&ex.loans.0, token, Change::A(token), &limits, &ex.spot_meta, &ex.reserves).map_or(0, |w| w.0);
    let b = largest_change(&ex.loans.0, token, Change::C(token), &limits, &ex.spot_meta, &ex.reserves).map_or(0, |w| w.0);
    let c = match &ex.reserves.0 {
        base::L1Map::Large(rows) => rows.len() as u64,
        base::L1Map::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(&token)).unwrap_or(0) as u64,
    };
    (a + b + c, ex.flags.lends() && ex.flags.closed)
}
