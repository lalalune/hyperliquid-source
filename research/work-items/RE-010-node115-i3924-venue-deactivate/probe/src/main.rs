//! Outcome deployer deactivation, #115 0x2c5f650..0x2c5fa7e (venue arm 88, operation 0).
//!
//! Types, field names and the error variants other than the three tags used here are
//! layout stand-ins. Offsets come from the node's code; see ../README.md.
use chrono::{NaiveDateTime, TimeDelta};
use rayon::prelude::*;
use std::hint::black_box;
use support::Map;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);

/// Stand-in with the size (0x70), alignment, `Ok` niche 0x1a2 and the tags this function stores.
#[repr(u16)]
pub enum Error {
    Zero = 0,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    SendsDisabled = 0x108,
    Text(String) = 0x160,
    Invalid(&'static str) = 0x191,
    Paused(u8) = 0x193,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

pub struct Deployer {
    words: [u64; 8],
    activated: NaiveDateTime, // +0x40
    active: bool,             // +0x4c
}

/// 0xa0-byte outcome row; only the deployer at +0x78 is read (by the rayon count 0x3ebdf70).
pub struct Outcome {
    head: [u64; 15],
    deployer: Option<Address>, // +0x78
    tail: [u64; 2],
}

#[repr(C)]
pub struct Outcomes {
    before: [u64; 18],
    rows: Vec<Outcome>, // +0x90
    middle: [u64; 19],
    deployers: Map<Address, Deployer>, // +0x140
}

impl Outcomes {
    /// Clears the active flag of a deployer row (inlined at 0x2c5f938).
    fn retire(&mut self, user: Address) {
        let key = user;
        if let Some(row) = self.deployers.get_mut(&key) {
            if row.active {
                row.active = false;
            }
        }
    }
    /// Outcomes deployed by `user`; the rayon callback 0x3ddbac0 stays a call.
    fn active_count(&self, user: Address) -> usize {
        self.rows.par_iter().map(|r| &r.deployer).filter(|w| **w == Some(user)).count()
    }
}

/// Ok value of the row lookup 0x420de90: address at +8 and row at +0x20 of the result.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Found<'a> {
    user: Address,
    row: &'a Deployer,
}

/// 0x420de90 in another crate, called through GOT slot 0x64e7e28.
extern "Rust" {
    fn active_deployer_row<'a>(user: &Address, outcomes: &'a Outcomes) -> Result<Found<'a>, Error>;
}

#[repr(C)]
pub struct State {
    a: [u64; 12],
    now: NaiveDateTime, // +0x60
    b: [u32; 27],
    outcomes: Outcomes, // +0xd8
    c: [u8; 0x2a8 - 0xd8 - std::mem::size_of::<Outcomes>()],
    paused: bool, // +0x2a8
    d: [u8; 0x42ac - 0x2a9],
    sends_disabled: bool, // +0x42ac
}

#[inline(never)]
pub fn deactivate_deployer(state: &mut State, user: &Address) -> Result<(), Error> {
    if state.sends_disabled {
        return Err(Error::SendsDisabled);
    }
    if state.paused {
        return Err(Error::Paused(7));
    }
    let found = unsafe { active_deployer_row(user, &state.outcomes) }?;
    let (user, row) = (found.user, found.row);
    let since = row.activated;
    let now = state.now;
    if now > support::saturating_add(&since, TimeDelta::seconds(183 * 86_400)) {
        if state.outcomes.active_count(user) != 0 {
            return Err(Error::Invalid("deployer has active outcomes"));
        }
        state.outcomes.retire(user);
        Ok(())
    } else {
        Err(Error::Invalid("min staking duration not met"))
    }
}

/// A second user of the same count, as in the node (0x3ddbac0 has 12 callers).
#[inline(never)]
pub fn has_outcomes(o: &Outcomes, user: &Address) -> bool {
    o.active_count(*user) != 0
}

fn main() {
    black_box(has_outcomes as fn(&Outcomes, &Address) -> bool);
    black_box(deactivate_deployer as fn(&mut State, &Address) -> Result<(), Error>);
    black_box(drop as fn(Error));
}
