// SPDX-License-Identifier: MIT
use std::{mem::MaybeUninit, sync::LazyLock};
#[allow(dead_code)]
#[path = "../RE-004-node115-defaults-and-chain-next/lib.rs"]
mod prior;

use indexmap::IndexMap;
#[derive(PartialEq, Eq, Clone, Copy)]
pub struct Key([u8; 20]);
impl std::hash::Hash for Key {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}

use prior::PerpUserDefault as Account;
#[repr(C)]
pub struct State {
    pre: [u64; 12],
    accounts: IndexMap<Key, Account>,
    middle: [u64; 20],
    oracle: [u64; 3],
}
#[repr(C)]
pub struct Check<'a> {
    keys: &'a [Key; 2],
    state: &'a State,
    asset: &'a u64,
    qty: &'a u64,
    price: &'a u64,
    mark: &'a std::cell::Cell<i64>,
    unused: &'a u64,
}
#[repr(C)]
struct Summary {
    value: i64,
    margin: u64,
    rest: [u64; 2],
}
use std::num::NonZeroU32;
#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(NonZeroU32),
    Isolated { leverage: NonZeroU32, raw_usd: i64 },
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    leverage: Leverage,
    size: i64,
    opaque: u64,
    funding: [u64; 2],
    extra: u64,
    table: u32,
}

#[path = "../RE-007-risk-netting-update/transition.rs"]
mod math;
// Report boundary inherited from the transition probe.
mod qty {
    pub fn quantity_alert(k: u8, loc: &'static std::panic::Location<'static>) {
        unsafe { out(k, loc) }
    }
    unsafe extern "Rust" {
        fn out(k: u8, loc: &'static std::panic::Location<'static>);
    }
}
#[path = "../RE-001-i3925-vaults-error-drop/src/lib.rs"]
mod errors;
use errors::Error;
unsafe extern "Rust" {

    fn cross(
        a: &Account,
        all: bool,
        req: u8,
        cap: MaybeUninit<u8>,
        oracle: &[u64; 3],
        meta: &State,
    ) -> Summary;
    fn position(a: &Account, asset: u64, state: &State) -> Position;
    #[track_caller]
    fn report(kind: u8);
}
static EMPTY: LazyLock<Account> = LazyLock::new(prior::perp_default);

#[inline(always)]
fn product(mark: i64, size: i64) -> Option<i64> {
    if mark < 0 {
        return None;
    }
    mark.checked_mul(size)
}
#[no_mangle]
pub fn io_cleanup() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}

#[no_mangle]
pub unsafe fn side(c: &Check, side: u32) -> Option<bool> {
    let [first, second] = c.keys;
    let key = if side == 0 { *first } else { *second };
    let s = c.state;
    let a = s.accounts.get(&key).unwrap_or(&EMPTY);
    let (value, m) = {
        let sum = unsafe { cross(a, false, 1, MaybeUninit::uninit(), &s.oracle, s) };
        let m = i64::try_from(sum.margin).unwrap();
        (sum.value, m)
    };
    let balance = a.extra as i64;
    let gap = value.checked_sub(m).unwrap_or_else(|| {
        unsafe { report(0) };
        value.saturating_sub(m)
    });
    let delta;
    let floor = balance
        .checked_sub(gap.max(0))
        .ok_or_else(|| Error::E196)
        .map_err(drop)
        .ok()?;
    let (row, cash) = {
        let pos = unsafe { position(a, *c.asset, s) };
        let q = i64::try_from(*c.qty).unwrap();
        delta = if side as u8 == 0 { q } else { -q };
        math::transition(pos, *c.price, delta, balance, floor, c.mark.get() as u64)?
    };
    let Position { leverage, size, .. } = row;
    let (tag, acc) = match leverage {
        Leverage::Cross(_) => (0u32, 0),
        Leverage::Isolated { raw_usd, .. } => (1, raw_usd),
    };
    let rest = value
        .checked_sub(balance)
        .ok_or_else(|| Error::E196)
        .map_err(drop)
        .ok()?;
    let rest = {
        let r = rest.checked_add(cash).ok_or_else(|| Error::E195);
        r.map_or(None, Some)?
    };
    let change = if tag == 0 {
        product(c.mark.get(), delta)?
    } else {
        0
    };
    let rest = {
        let r = rest.checked_add(change).ok_or_else(|| Error::E195);
        r.map_or(None, Some)?
    };
    let mut other = product(c.mark.get(), size).unwrap();
    if tag == 1 {
        other = other.checked_add(acc).unwrap_or_else(|| {
            unsafe { report(0) };
            other.saturating_add(acc)
        });
    }
    Some(((rest >= -100) as u8 & ((tag as u8 ^ 1) | (other >= -100) as u8)) != 0)
}

const _: () = assert!(std::mem::offset_of!(State, oracle) == 0x148);

const _: () = {
    assert!(std::mem::size_of::<Account>() == 120);
    assert!(std::mem::size_of::<Position>() == 64);
    assert!(std::mem::size_of::<Option<(Position, i64)>>() == 72);
    assert!(std::mem::offset_of!(State, accounts) == 0x60);
};

// Additional callers of the map and hash methods for codegen only.
use indexmap::map::RawEntryApiV1;
#[inline(never)]
#[no_mangle]
pub fn raw(s: &State, h: u64, key: &Key) -> u64 {
    s.accounts
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, key)
        .map_or(0, |r| r.1.extra)
}
#[inline(never)]
#[no_mangle]
pub fn entry(s: &mut State, k: Key, v: Account) -> u64 {
    s.accounts.entry(k).or_insert(v).extra
}
#[no_mangle]
pub fn account_by_id(s: &IndexMap<u64, Account>, k: &u64) -> u64 {
    s.get(k).map_or(0, |a| a.extra)
}
