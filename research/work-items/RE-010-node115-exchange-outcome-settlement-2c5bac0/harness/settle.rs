//! Direct outcome settlement of node #115: 0x2c5bac0.
//!
//! Independently written. Offsets, sizes, constants, the order of the calls and the owner of each value come from the target; names
//! are descriptive. The settlement of the books is a stand-in that only models the interface.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;

use other::{event, fallback, is_zero, Address, Error, Questions};

mod jem;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Status {
    Other = 0,
    Settled = 0x25,
    Last,
}

#[repr(C)]
pub struct Exchange {
    before: [u64; 27],
    /// +0xd8
    questions: Questions,
    between: [u64; 50],
    /// +0x2a8
    failed: bool,
    gap: [u64; 280],
    marks: [u64; 1],
    /// +0xb78
    affected: BTreeSet<Address>,
}

fn note_user(users: &mut BTreeSet<Address>, user: &Address) {
    users.insert(*user);
}

impl Exchange {
    /// Stand-in for the separately compiled settlement of the books (0x2c20a90).
    #[inline(never)]
    fn settle(&mut self, outcome: u64, price: f64, details: String) -> Status {
        assert!(black_box(outcome) != 5);
        self.marks[0] = black_box(details.len() as u64) + black_box(price) as u64;
        black_box(Status::Other)
    }

    /// Mark the failure, report it, remember the user unless the address is zero.
    fn finish(&mut self, failed: bool, user: &Address) -> Result<(), Error> {
        if !failed {
            return Ok(());
        }
        self.failed = true;
        event(4, Location::caller());
        // The second field only sizes the stack slot; see the README.
        let tested = (*user, 0u8);
        if !is_zero(&tested.0) {
            note_user(&mut self.affected, user);
        }
        Err(Error::Rejected)
    }

    /// Settle an outcome at a price between 0 and 1; if its question then has a fallback outcome, settle that at 0.
    #[inline(never)]
    pub fn settle_outcome(&mut self, price: f64, user: &Address, outcome: u64, details: String) -> Result<(), Error> {
        if !price.is_finite() || price < 0.0 || price > 1.0 {
            return Err(Error::Invalid("invalid settlement price"));
        }
        let other = fallback(&self.questions, outcome, price)?;
        let status = self.settle(outcome, price, details);
        let failed = match other {
            Some(other) => status != Status::Settled || self.settle(other, 0.0, String::new()) != Status::Settled,
            None => status != Status::Settled,
        };
        let user = *user;
        self.finish(failed, &user)
    }
}

// A second caller, and further users of the set, which keep the settlement and the vacant insertion out of line as in the node.
#[inline(never)]
pub fn settle_half(exchange: &mut Exchange, user: &Address, outcome: u64) -> bool {
    exchange.settle_outcome(0.5, user, outcome, String::from("a")).is_err()
}
#[inline(never)]
pub fn settle_given(exchange: &mut Exchange, price: f64, user: &Address, details: String) -> Result<(), Error> {
    exchange.settle_outcome(price, user, 7, details)
}
#[inline(never)]
pub fn add_user(users: &mut BTreeSet<Address>, user: Address) -> bool {
    users.insert(user)
}

fn main() {
    black_box(settle_half as fn(&mut Exchange, &Address, u64) -> bool);
    black_box(settle_given as fn(&mut Exchange, f64, &Address, String) -> Result<(), Error>);
    black_box(add_user as fn(&mut BTreeSet<Address>, Address) -> bool);
}
