// SPDX-License-Identifier: MIT
//! RE-007 #3916. Node 115 spot debit. Based on the MIT spot-debit,
//! spot-keyed-debit and checked-hold probes. Units are integer token wei.
#![allow(dead_code)]
#[path = "map.rs"]
mod map;
#[path = "l1/src/qtys/mod.rs"]
mod qtys;
#[path = "l1/src/spot_clearinghouse/mod.rs"]
mod spot_clearinghouse;

use map::L1Map;
use metadata::{Address, Tracker};
use node115_overflow_event::overflow_event::{Kind, overflow_event};
use qtys::Wei;
use std::hash::{Hash, Hasher};
use std::mem::size_of;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct User(Address);

impl Hash for User {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[derive(Default, Debug, PartialEq)]
#[repr(C)]
pub struct Balance {
    total: u64,
    hold: u64,
    extra: u64,
}

type Balances = L1Map<usize, Balance>;
type Pool = L1Map<usize, u64>;

// Only the first map is read by the debit. The second header and the
// remaining two words match both 80-byte default constructions.
#[derive(Default)]
#[repr(C)]
struct State {
    balances: Balances,
    auxiliary: Pool,
    other: (u64, u64),
}

type Users = indexmap::IndexMap<User, State>;

#[repr(C)]
pub struct Ledger {
    header: [u64; 2],
    meta: metadata::Meta,
    meta_tail: [u8; 0x360 - size_of::<metadata::Meta>()],
    users: Users,
    user_tail: [u8; 0x530 - 0x370 - size_of::<Users>()],
    pool: Pool,
    pool_tail: [u8; 0x590 - 0x530 - size_of::<Pool>()],
    tracker: Tracker,
}

#[repr(C)]
pub struct Share {
    tag: bool,
    id: User,
}

#[repr(C)]
pub struct Fee {
    part: i64,
    other: i64,
}

#[inline(always)]
#[track_caller]
fn quantity_alert(_: u32, _: &'static std::panic::Location<'static>) {
    overflow_event(Kind::K0);
}

#[inline(never)]
fn track(t: &mut Tracker, k: Address, token: u64) {
    metadata::track(t, k, token);
}

// Other consumers of the same map and variable-length hash writer.
#[unsafe(no_mangle)]
pub fn user_count(l: &Ledger, k: &User) -> Option<usize> {
    l.users.get(k).map(|row| row.balances.len())
}

#[unsafe(no_mangle)]
pub fn hash_slice(random: &std::hash::RandomState, data: &[u8]) -> u64 {
    use std::hash::BuildHasher;
    let mut state = random.build_hasher();
    state.write(data);
    state.finish()
}

#[inline(always)]
fn sub(a: u64, b: u64) -> u64 {
    let mut v = Wei(a);
    v -= Wei(b);
    v.0
}

#[inline(always)]
fn add(a: u64, b: u64) -> u64 {
    let mut v = Wei(a);
    v += Wei(b);
    v.0
}

#[inline(always)]
fn balance<'a>(users: &'a mut Users, user: &User, token: usize) -> &'a mut Balance {
    users
        .entry(*user)
        .or_default()
        .balances
        .entry(token)
        .or_default()
}

#[inline(always)]
fn credit(l: &mut Ledger, key: User, token: usize, amt: u64) {
    let b = balance(&mut l.users, &key, token);
    track(&mut l.tracker, key.0, token as u64);
    b.total = add(b.total, amt);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn split(l: &mut Ledger, user: &User, t: usize, requested: u64, share: &Share, f: &Fee) {
    fn checked_hold(b: &Balance, requested: u64) -> Option<u64> {
        b.hold.checked_add(requested).filter(|v| *v <= b.total)
    }
    let b = balance(&mut l.users, user, t);
    let paid = if checked_hold(b, requested).map_or(false, |_| true) {
        requested
    } else {
        sub(b.total, b.hold)
    };
    b.hold = add(b.hold, paid);
    b.total = spot_clearinghouse::types::debit(Wei(b.total), Wei(paid)).0;
    b.hold = sub(b.hold, paid);

    let mut first = 0;
    let good = if f.part == 0 {
        false
    } else if (f.part | f.other) < 0 {
        false
    } else {
        share.tag
    };
    if good {
        let key = share.id;
        first = (f.part.max(0) as u64).min(paid);
        credit(l, key, t, first);
    }
    let mut rest = sub(paid, first);
    if let Some(c) = metadata::recipient(&l.meta, t, rest).credit() {
        let id = User(c.address);
        credit(l, id, t, c.amount);
        rest = sub(rest, c.amount);
    }
    let dest = l.pool.entry(t).or_default();
    *dest = add(*dest, rest);
}

mod cases;
fn main() {
    cases::run();
}
