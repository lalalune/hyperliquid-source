//! Moves an amount between a user's two ledgers and logs an event.
#![allow(dead_code)]
use events::{Event, Hash, Log, Time, User, record};
use std::collections::BTreeMap;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Check = Result<(), Error>;

/// 112 bytes.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Halted = 0x108,
    Last = 0x1a1,
}

#[repr(C)]
pub struct Context { first: u64, rest: [u64; 3], second: u64 }
#[cfg(not(recording))]
#[repr(C)]
pub struct State {
    context: Option<Context>,
    p0: [u8; 0x30],
    now: Time,
    p1: [u8; 0xb2e],
    chain: u8,
    log: Log,
    p2: [u8; 0x3710],
    halted: bool,
    p3: [u8; 0x100],
}
/// The recording router's log is larger and sits earlier.
#[cfg(recording)]
#[repr(C)]
pub struct State {
    context: Option<Context>,
    p0: [u8; 0x30],
    now: Time,
    p1: [u8; 0x754],
    log: Log,
    p2: [u8; 0x3da],
    chain: u8,
    p3: [u8; 0x3711],
    halted: bool,
    p4: [u8; 0x100],
}

const _: () = {
    use std::mem::offset_of as at;
    let more = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(at!(State, now) == 0x60 && at!(State, log) == if cfg!(recording) { 0x7c0 } else { 0xb9b });
    assert!(at!(State, chain) == 0xb9a + more && at!(State, halted) == 0x42ac + more);
    assert!(size_of::<Error>() == 112);
};

/// Stand-ins for callees outside this comparison.
mod callees {
    use super::*;
    #[inline(never)]
    pub fn digest(chain: u8, second: u64, first: u64, index: u64) -> Hash {
        b((chain, second, first, index));
        b([0; 32])
    }
    #[inline(never)]
    pub fn transfer(s: &mut State, place: u64, user: &User, out: bool, amount: u64) -> Check {
        b((s, place, user, out, amount));
        b(Ok(()))
    }
}
use callees::*;

fn units(raw: u64) -> f64 { raw as f64 / 1e6 }

// As a method of `State`, this gives the same text but another start of the protected range.
fn hash(context: &Option<Context>, chain: u8) -> Hash {
    match context {
        Some(c) => digest(chain, c.second, c.first, 0),
        None => [0; 32],
    }
}

pub fn inner(s: &mut State, user: &User, amount: u64, to: bool) -> Check {
    if s.halted {
        return Err(Error::Halted);
    }
    transfer(s, 0, user, !to, amount)?;
    record(&s.log, vec![*user], s.now, hash(&s.context, s.chain), Event::V13 { usd: units(amount), to });
    Ok(())
}

fn main() {
    b(inner as *const ());
}
