//! Applies a vote and, when the vote completes something, logs an event for the user it names.
#![allow(dead_code, improper_ctypes)]
use events::{Event, Hash, Log, Time, User, record};
use std::collections::BTreeMap;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Check = Result<(), Error>;

/// 112 bytes.
#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>, String) = 4,
    Lists(BTreeMap<String, Vec<u64>>) = 5,
    Amount(u64) = 0x154,
    Empty = 0x156,
    Last = 0x1a1,
}

#[repr(C)]
pub struct Vote { head: [u64; 4], other: u64, amount: u64, user: User }
#[repr(C)]
pub struct Token { p0: [u8; 0x4c0], price: u64, p1: [u64; 4] }
pub type Votes = [u64; 0x43];
pub type Keys = [u64; 12];
#[cfg(not(recording))]
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    now: Time,
    p1: [u8; 0x754],
    tokens: Vec<Token>,
    p2: [u8; 0x3c3],
    log: Log,
    p3: [u8; 4],
    votes: Votes,
    p4: [u8; 0x3150],
    keys: Keys,
}
/// The recording router's log is larger and comes before the tokens.
#[cfg(recording)]
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    now: Time,
    p1: [u8; 0x754],
    log: Log,
    tokens: Vec<Token>,
    p2: [u8; 0x3c8],
    votes: Votes,
    p4: [u8; 0x3150],
    keys: Keys,
}

const _: () = {
    use std::mem::offset_of as at;
    let more = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(at!(State, now) == 0x60 && at!(State, log) == if cfg!(recording) { 0x7c0 } else { 0xb9b });
    assert!(at!(State, tokens) == 0x7c0 + more && at!(State, votes) == 0xba0 + more);
    assert!(at!(State, keys) == 0x3f08 + more && at!(Token, price) == 0x4c0);
    assert!(at!(Vote, other) == 0x20 && at!(Vote, amount) == 0x28 && at!(Vote, user) == 0x30);
    assert!(size_of::<Error>() == 112);
};

unsafe extern "Rust" {
    fn add(votes: &mut Votes, v: &Vote, caller: &User, keys: &Keys, now: Time) -> Result<Option<Hash>, Error>;
}

const LIMIT: u64 = u64::MAX / 20;

fn small(amount: u64) -> Check {
    if amount < LIMIT { Ok(()) } else { Err(Error::Amount(amount)) }
}
fn units(raw: u64) -> f64 { raw as f64 / 1e6 }

impl State {
    #[inline]
    fn token(&self) -> Result<&Token, Error> { self.tokens.first().ok_or(Error::Empty) }
}

pub fn apply(s: &mut State, caller: &User, v: &Vote) -> Check {
    small(v.amount)?;
    if let Some(hash) = &unsafe { add(&mut s.votes, v, caller, &s.keys, s.now) }? {
        let event = Event::Added { usd: units(v.amount), other: v.other, price: units(s.token().unwrap().price) };
        record(&s.log, vec![v.user], s.now, *hash, event);
    }
    Ok(())
}


fn main() {
    b(apply as *const ());
}
