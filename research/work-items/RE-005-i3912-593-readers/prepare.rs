// SPDX-License-Identifier: MIT
//! Independent #115 exchange batch preparation projection. Only statically inspect the
//! object build. Unresolved Rust imports represent unclaimed operations on other state.
#![allow(dead_code, improper_ctypes)]
#[cfg(not(test))]
mod base;
mod ex;
mod l1_map;
mod model;
mod shares;
mod types;
use indexmap::IndexMap;
use model::Error;
use shares::Share;
use std::hint::black_box;
use std::slice::Iter;
use types::{Address, Exchange};

#[derive(Copy, Clone)]
enum Group {
    Na,
    Normal,
    Position,
    P(u32),
}
impl Group {
    fn priority(self) -> u32 {
        if let Self::P(p) = self { p } else { 0 }
    }
}

#[repr(C)]
struct Builder {
    rows: Vec<Share>,
    fee: u64,
    primary: Address,
}
#[repr(C)]
struct Batch<T> {
    orders: Vec<T>,
    builder: Option<Builder>,
    group: Group,
}
// Byte 54 is the last Boolean and also the compiler's Option<Row> niche.
#[repr(C, align(8))]
struct Row {
    fields: [u8; 53],
    side: bool,
    reduce: bool,
}
#[repr(C, align(8))]
struct Prepared {
    fields: [u8; 25],
    trigger: Option<bool>,
    pad: [u8; 14],
    asset: usize,
    side: bool,
    reduce: bool,
    tail: [u8; 22],
}
// IndexMap item stride 0x100. Value first, L1Map at +0x80, key at +0xe8.
#[repr(C, align(16))]
struct Permissions {
    head: [u8; 0x80],
    approved: l1_map::L1Map<Address, u64>,
    tail: [u8; 0x40],
}
#[repr(C)]
struct Aliases {
    pad: [u8; 0x48],
    index: AliasIndex,
}
#[repr(C)]
struct AliasRow {
    hash: usize,
    key: Address,
    value: Address,
}
#[repr(C)]
struct AliasIndex {
    rows: Vec<AliasRow>,
    table: [u8; 32],
    state: [u64; 2],
}
impl AliasIndex {
    #[inline(always)]
    fn resolve(&self, user: Address) -> Option<Address> {
        let i = match self.rows.as_slice() {
            [] => return None,
            [row] => (row.key == user).then_some(0)?,
            _ => self.search(index_hash(self.state[0], self.state[1], &user), &user)?,
        };
        Some(self.rows[i].value)
    }
    #[inline(never)]
    fn search(&self, hash: u64, user: &Address) -> Option<usize> {
        unsafe { index_search(self, hash, user) }
    }
}
#[inline(never)]
fn index_hash(a: u64, b: u64, user: &Address) -> u64 {
    unsafe { key_hash(a, b, user) }
}
#[repr(C)]
struct State<A> {
    ex: Exchange<A>,
    before_approvals: [u8; 0x888 - 0x7d8],
    accounts: IndexMap<Address, Permissions>,
    before_stake: [u8; 0xd88 - 0x8d0],
    staking: [u8; 8],
    before_config: [u8; 0x3858 - 0xd90],
    delay: [u64; 8],
    before_alias: [u8; 0x3c58 - 0x3898],
    aliases: Aliases,
}
type Wide = [u8; 0xb70];
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Row, side) == 53 && offset_of!(Row, reduce) == 54);
    assert!(offset_of!(Prepared, trigger) == 25 && offset_of!(Prepared, asset) == 40);
    assert!(offset_of!(Prepared, side) == 48 && offset_of!(Prepared, reduce) == 49);
    assert!(offset_of!(Batch<Row>, builder) == 24 && offset_of!(Batch<Row>, group) == 80);
    assert!(offset_of!(Builder, fee) == 24 && offset_of!(Builder, primary) == 32);
    assert!(offset_of!(Permissions, approved) == 128 && size_of::<Permissions>() == 224);
    assert!(size_of::<AliasRow>() == 48 && offset_of!(AliasRow, value) == 28);
    assert!(offset_of!(Aliases, index) == 0x48 && offset_of!(AliasIndex, state) == 0x38);
    assert!(
        offset_of!(State<()>, accounts) == 0x888 && offset_of!(State<Wide>, accounts) == 0x13f8
    );
    assert!(offset_of!(State<()>, staking) == 0xd88 && offset_of!(State<Wide>, staking) == 0x18f8);
    assert!(offset_of!(State<()>, aliases) == 0x3c58 && offset_of!(State<Wide>, delay) == 0x43c8);
    assert!(size_of::<Row>() == 56 && size_of::<Prepared>() == 72);
    assert!(size_of::<Batch<Row>>() == 88 && size_of::<Batch<Prepared>>() == 88);
    assert!(std::mem::offset_of!(State<()>, delay) == 0x3858);
    assert!(std::mem::offset_of!(State<Wide>, aliases) == 0x47c8);
    assert!(size_of::<Result<Batch<Prepared>, Error>>() == 112);
};
type Costs = Vec<(usize, u64)>;
// Release imports keep state-dependent row, fee and alias helpers opaque.
// Synthetic tests substitute bounded values and never dereference a state pointer.
#[cfg(test)]
mod prep_cases;
#[cfg(test)]
use prep_cases::*;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn key_hash(a: u64, b: u64, user: &Address) -> u64;
    fn index_search(index: &AliasIndex, hash: u64, user: &Address) -> Option<usize>;
    fn delay(config: [u64; 8], p: u32, rows: Iter<'_, Row>) -> Result<(), Error>;
    fn convert(
        r: Row,
        user: Address,
        state: *const u8,
        spot: bool,
        offset: usize,
    ) -> Result<Prepared, Error>;
    fn alias(map: &Aliases, user: Address) -> Option<Address>;
    fn staking(s: &[u8; 8], user: &Address) -> u64;
    fn cost(
        r: &Prepared,
        state: *const u8,
        spot: bool,
        offset: usize,
    ) -> Result<(usize, u64), Error>;
    fn required(
        s: *const u8,
        costs: &[(usize, u64)],
        p: u32,
        spot: bool,
        offset: usize,
    ) -> Result<u64, Error>;
}

#[inline(never)]
fn check_delay(config: [u64; 8], priority: u32, rows: Iter<'_, Row>) -> Result<(), Error> {
    unsafe { delay(config, priority, rows) }
}
#[inline(never)]
fn convert_row<A, const SPOT: bool>(
    r: Row,
    user: Address,
    s: &State<A>,
) -> Result<Prepared, Error> {
    unsafe { convert(r, user, std::ptr::from_ref(s).cast(), SPOT, size_of::<A>()) }
}
#[inline(never)]
fn required_perp<A>(s: &State<A>, costs: &[(usize, u64)], p: u32) -> Result<u64, Error> {
    unsafe {
        required(
            std::ptr::from_ref(s).cast(),
            costs,
            p,
            false,
            size_of::<A>(),
        )
    }
}
#[inline(never)]
fn required_spot(s: &[u8; 0x3f0], costs: &[(usize, u64)], p: u32) -> Result<u64, Error> {
    unsafe { required(std::ptr::from_ref(s).cast(), costs, p, true, 0) }
}
#[inline(always)]
fn check<A, const SPOT: bool>(
    b: &Batch<Prepared>,
    user: Address,
    s: &State<A>,
) -> Result<(), Error> {
    if b.group.priority() > 100_000_000 {
        return Err(Error::E182);
    }
    let Some(first) = b.orders.first() else {
        return Err(Error::E110);
    };
    if SPOT {
        if b.orders.iter().any(|r| r.trigger.is_some()) {
            return Err(Error::E260("Placing trigger orders"));
        }
        if matches!(b.group, Group::Normal | Group::Position) {
            return Err(Error::E260("TP/SL"));
        }
    }
    // An alias lookup is lazy and shared by builder approval and a positive priority bid.
    let mut owner = None;
    let resolve = || {
        let mut who = user;
        let key = if SPOT {
            unsafe { alias(&s.aliases, user) }
        } else {
            s.aliases.index.resolve(user)
        };
        if let Some(u) = key {
            who = u;
        }
        who
    };
    if let Some(b) = &b.builder {
        let who = resolve();
        owner = Some(who);
        if b.fee > if SPOT { 1000 } else { 100 } {
            return Err(Error::E314);
        }
        shares::validate(b.primary, &b.rows, &s.ex)?;
        let Some(a) = s.accounts.get(&who) else {
            return Err(Error::E313);
        };
        if b.fee > 0 && b.fee > a.approved.get(&b.primary).copied().unwrap_or(0) {
            return Err(Error::E313);
        }
    }
    let p = b.group.priority();
    if p != 0 {
        let who = owner.unwrap_or_else(resolve);
        let it = b
            .orders
            .iter()
            .map(|r| unsafe { cost(r, std::ptr::from_ref(s).cast(), SPOT, size_of::<A>()) });
        let costs = it.collect::<Result<Costs, Error>>()?;
        let amount = if SPOT {
            required_spot(&s.ex.head, &costs, p)?
        } else {
            required_perp(s, &costs, p)?
        };
        if amount > unsafe { staking(&s.staking, &who) } {
            return Err(Error::E184);
        }
    }
    // Both grouped modes validate every child before rejecting the count.
    if !SPOT {
        let (rows, side) = match b.group {
            Group::Na | Group::P(_) => return Ok(()),
            Group::Normal => {
                if first.trigger.is_some() {
                    return Err(Error::E114);
                }
                (&b.orders[1..], !first.side)
            }
            Group::Position => (&b.orders[..], first.side),
        };
        for r in rows {
            if r.trigger.is_none() {
                return Err(Error::E115);
            }
            if r.side != side {
                return Err(Error::E111);
            }
            if !r.reduce {
                return Err(Error::E112);
            }
            if r.asset != first.asset {
                return Err(Error::E116);
            }
        }
        if !(1..=2).contains(&rows.len()) {
            return Err(Error::E113);
        }
    }
    Ok(())
}

#[inline(never)]
fn prepare<A, const SPOT: bool>(
    b: Batch<Row>,
    user: Address,
    s: &State<A>,
) -> Result<Batch<Prepared>, Error> {
    check_delay(s.delay, b.group.priority(), b.orders.iter())?;
    let Batch {
        orders,
        builder,
        group,
    } = b;
    let mut out = Vec::new();
    // Consume the input vector before the late checks, including on the first error.
    for row in orders {
        out.push(convert_row::<A, SPOT>(row, user, s)?);
    }
    let b = Batch {
        orders: out,
        builder,
        group,
    };
    check::<A, SPOT>(&b, user, s)?;
    Ok(b)
}
fn main() {
    black_box(prepare::<(), true> as fn(_, _, &_) -> _);
    black_box(prepare::<Wide, true> as fn(_, _, &_) -> _);
    black_box(prepare::<(), false> as fn(_, _, &_) -> _);
    black_box(prepare::<Wide, false> as fn(_, _, &_) -> _);
    black_box(std::ptr::drop_in_place::<Batch<Prepared>> as unsafe fn(*mut _));
    black_box(std::ptr::drop_in_place::<Error> as unsafe fn(*mut _));
}
