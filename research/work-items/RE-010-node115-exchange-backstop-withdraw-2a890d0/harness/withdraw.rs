//! Backstop withdrawal guard of node #115: 0x2a890d0 and its copies 0x559ff80 and 0x55a01a0.
//!
//! Independently written. Offsets, sizes and calls come from the target; names are descriptive and the functions
//! marked "stand-in" only fix the interface of a node function.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

mod jem;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// Sorted deque while small, tree when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);

/// 12 bytes at state+0x60, copied as one word and a half word.
#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Time(pub u64, pub u32);

/// The part of the state that the simulation reads, at +0x670; `prices` is at +0x6c8.
#[repr(C)]
pub struct BorrowLend {
    head: [u64; 11],
    prices: L1Map<u64, [u64; 4]>,
    tail: [u64; 10],
}

#[repr(C)]
pub struct State {
    head: [u64; 12],
    time: Time,
    pad: [u64; 2],
    spot: [u64; 4],
    mid: [u64; (0x670 - 0xa0) / 8],
    borrow_lend: BorrowLend,
}

/// One byte, 0 to 16; `Ok(())` is 17. Only 12 (the exact amount cannot be met) is named here.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Status {
    S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, Unmet, S13, S14, S15, S16,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Operation { Supply, Borrow, Repay, Withdraw }

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode { Normal, Other }

#[repr(u64)]
pub enum Request { A(u64), B(u64), C(u64), Withdraw }

pub struct Query<'a> {
    token: u64,
    request: Request,
    amount: Option<u64>,
    spot: &'a [u64; 4],
    prices: &'a L1Map<u64, [u64; 4]>,
    account: Option<&'a u64>,
    time: Time,
    user: User,
}

#[repr(u64)]
pub enum Tag { A, B }

/// 0x118 bytes: the reserve and account after the attempt, the amount taken, and whether an attempt was lowered.
#[repr(C)]
pub struct Outcome {
    tag: Tag,
    reserve: [u64; 21],
    positions: L1Map<u64, [u64; 4]>,
    rest: [u64; 7],
    taken: u64,
    lowered: bool,
}

/// Stand-in: the simulation of up to three attempts (0x27622f0, 0x5491190).
#[inline(never)]
fn simulate(pool: &BorrowLend, query: &Query) -> Result<Option<Outcome>, Status> {
    let (_, query) = black_box((pool, query));
    match query.token {
        3 => Err(Status::S1),
        4 => Ok(None),
        _ => Ok(Some(black_box(unsafe { std::mem::zeroed() }))),
    }
}

/// Stand-in: credit the balance and store the outcome (0x2a89500, 0x55a12e0, 0x55a07e0).
#[inline(never)]
fn store(state: &mut State, user: User, token: u64, operation: Operation, outcome: Outcome, mode: Mode) {
    let seen = black_box((state as *mut State, user, token, operation as u8, outcome, mode as u8));
    if seen.2 == 4 {
        panic!("stand-in can unwind");
    }
}

pub struct Backstop<'a> {
    state: &'a mut State,
    user: User,
}

impl Backstop<'_> {
    /// Withdraw `amount` of `token`, or as much as possible without an amount. A given amount must be met exactly.
    #[inline(never)]
    pub fn withdraw(&mut self, token: u64, amount: Option<u64>) -> Result<(), Status> {
        if amount == Some(0) {
            return Ok(());
        }
        let state = &mut *self.state;
        let outcome = {
            let Some(outcome) = simulate(
                &state.borrow_lend,
                &Query {
                    user: self.user,
                    time: state.time,
                    token,
                    request: Request::Withdraw,
                    amount,
                    spot: &state.spot,
                    prices: &state.borrow_lend.prices,
                    account: None,
                },
            )?
            else {
                return Ok(());
            };
            outcome
        };
        let wanted = amount.unwrap_or(outcome.taken);
        if outcome.lowered || wanted != outcome.taken {
            return Err(Status::Unmet);
        }
        store(state, self.user, token, Operation::Withdraw, outcome, Mode::Normal);
        Ok(())
    }
}

// Further users of the callees, as in the node: `store` keeps its operation and mode arguments, and
// `BTreeMap<u64, [u64; 4]>` has a second by-value iteration.
#[inline(never)]
pub fn other_store(state: &mut State, user: User, token: u64, operation: Operation, outcome: Outcome, mode: Mode) {
    store(state, user, token, operation, outcome, mode)
}

#[inline(never)]
pub fn rows(map: BTreeMap<u64, [u64; 4]>) -> Vec<(u64, [u64; 4])> {
    map.into_iter().collect()
}

fn main() {
    black_box(Backstop::withdraw as fn(&mut Backstop<'static>, u64, Option<u64>) -> Result<(), Status>);
    black_box(other_store as fn(&mut State, User, u64, Operation, Outcome, Mode));
    black_box(rows as fn(BTreeMap<u64, [u64; 4]>) -> Vec<(u64, [u64; 4])>);
}
