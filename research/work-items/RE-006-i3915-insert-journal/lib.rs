// MIT. RE-006 #3915. Static reconstruction of the two perp trailing insertions.
#![allow(dead_code)]
mod allocator;
mod l1_map;
mod record;
mod row;
use indexmap::IndexMap;
use l1_map::L1Map;
use record::{Entry, Event, Inline, Names, Store};
use row::Row;
use std::mem::MaybeUninit;
type User = [u8; 20];
type Stamp = [u8; 12];
type Digest = [u8; 32];
#[repr(C)]
#[derive(Default)]
pub struct Order {
    kind: Kind,
    prefix: [u64; 5],
    children: Vec<u64>,
    gap: [u64; 2],
    rows: Option<Vec<[u64; 4]>>,
    middle: [u64; 6],
    side: u8,
    rest: [[u8; 11]; 5],
}
#[repr(C)]
#[derive(Default)]
struct Orders {
    other: [u64; 4],
    by_id: L1Map<u64, Stored>,
}
#[repr(C)]
pub struct Book {
    before: [u64; 29],
    accounts: L1Map<User, Orders>,
    gap: u64,
    market: u64,
}
#[repr(C)]
struct Dex([u64; 162]);
#[repr(C)]
pub struct State<const N: usize> {
    mode: u32,
    pad: u32,
    a: u64,
    gap: [u64; 3],
    b: u64,
    spare: u64,
    next: u64,
    rest: [u64; 4],
    stamp: Stamp,
    tail: [u8; N],
    dexes: Vec<Dex>,
    opaque: [u64; 50],
    users: IndexMap<User, [u64; 8]>,
    unused: [u8; 0xd0 - size_of::<IndexMap<User, [u64; 8]>>()],
    counts: L1Map<User, u64>,
    between: u64,
    limit: u64,
    total: u64,
    end: [u8; 0x12a],
    flag: u8,
}
#[repr(C)]
pub struct Posted {
    row: Row,
    extra: Option<Vec<[u64; 4]>>,
    opaque: MaybeUninit<[u8; 32]>,
    stamp: Stamp,
    user: User,
    active: u8,
    value: Digest,
    last: u8,
}
pub enum Update {
    Shift(u64, Row, Option<Vec<[u64; 4]>>),
    Post(Posted),
    End,
}
pub enum Journal {
    Small([u64; 9]),
    Change(Update),
    Text(Names, [u64; 5]),
    Many(Vec<Entry>),
    Single(Inline, [u64; 5]),
    Event(Event),
    Pending(Inline, [u64; 6]),
    Ready(Inline, [u64; 8]),
    Saved(Store, u64),
}
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Reply {
    Market = 0x67,
    Policy(u32, [u64; 4]) = 0xc8,
    Full = 0xdf,
    UserFull = 0xe0,
    Inserted(u64) = 0x1a2,
}
#[repr(C)]
struct Selector(u8, User, u8);
type Wide = State<{ 0x1330 - 0x6c }>;
type Narrow = State<{ 0x7c0 - 0x6c }>;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn wide_policy(state: &Wide, input: &Selector) -> [u64; 4];
    fn narrow_policy(state: &Narrow, input: &Selector) -> [u64; 4];
    fn build_row(market: u64, order: &Order, id: u64, dex: &Dex) -> Row;
    fn metadata(flag: u8, b: u64, a: u64, zero: u64) -> Digest;
}
fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}
#[inline(always)]
fn insert<const N: usize>(
    book: &mut Book,
    market: u64,
    order: Order,
    user: &User,
    state: &mut State<N>,
    log: &mut Vec<Journal>,
    policy: unsafe extern "Rust" fn(&State<N>, &Selector) -> [u64; 4],
) -> Reply {
    if book.market != market {
        return Reply::Market;
    }
    if state.counts.get(user).is_some_and(|n| *n >= 10) {
        return Reply::UserFull;
    }
    if state.total >= state.limit {
        return Reply::Full;
    }
    // The static object assumes compatible Rust helpers. Tests supply synthetic ones.
    let response = unsafe { policy(state, &Selector(2, *user, order.side)) };
    if response[0] != (1 << 63) + 27 {
        let asset = match market {
            0..=9999 => market as u32,
            10000..=99_899_999 => market as u32 + 100_000,
            _ => u32::MAX,
        };
        return Reply::Policy(asset, response);
    }
    let stamp = state.stamp;
    let id = state.next;
    bump(&mut state.next);
    let dex = state
        .dexes
        .get((market / 10000) as usize)
        .expect("missing dex");
    let row = unsafe { build_row(market, &order, id, dex) };
    book.accounts
        .entry(*user)
        .or_default()
        .by_id
        .insert(id, Stored::Plain(order));
    bump(&mut state.users.entry(*user).or_default()[4]);
    bump(&mut state.total);
    bump(state.counts.entry(*user).or_default());
    let value = if state.mode == 1 {
        unsafe { metadata(state.flag, state.b, state.a, 0) }
    } else {
        [0; 32]
    };
    log.push(Journal::Change(Update::Post(Posted {
        row,
        extra: None,
        opaque: MaybeUninit::uninit(),
        stamp,
        user: *user,
        active: 1,
        value,
        last: 0,
    })));
    log.push(Journal::Change(Update::End));
    Reply::Inserted(id)
}
macro_rules! layout {
    ($name:ident,$state:ty,$policy:ident) => {
        #[unsafe(no_mangle)]
        pub fn $name(
            book: &mut Book,
            market: u64,
            order: Order,
            user: &User,
            state: &mut $state,
            log: &mut Vec<Journal>,
        ) -> Reply {
            insert(book, market, order, user, state, log, $policy)
        }
    };
}
layout!(high, Wide, wide_policy);
layout!(low, Narrow, narrow_policy);
#[repr(u64)]
#[derive(Default)]
enum Kind {
    #[default]
    First,
    Second,
}
#[repr(C)]
struct Alternate(
    [u64; 6],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
    [u64; 12],
);
enum Stored {
    Plain(Order),
    Shift(Alternate),
}
#[cfg(test)]
use fixtures::*;
#[cfg(test)]
mod fixtures;
