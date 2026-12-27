//! Adding an outcome to a question and settling its holders, as rebuilt for node #115.
//!
//! Independently written. Type and function names are descriptive, not recovered.
//! Functions marked `Contract` only fix the calling convention of a node
//! function; their bodies are placeholders and are not compared.
#![allow(dead_code)]
use std::any::Any;
use std::hint::black_box;
use std::panic::Location;

use holders::{Amount, Holders};
use question::Question;

#[global_allocator]
static ALLOCATOR: jemalloc::Jemalloc = jemalloc::Jemalloc;
mod jemalloc;

/// Gives a module enough code of its own to change how rustc splits the crate
/// into codegen units. Only that split matters. This code gets no credit.
macro_rules! own_unit {
    ($item:ty: $($n:literal)*) => {
        #[inline(never)]
        fn around<const N: u64>(item: $item, map: &mut std::collections::BTreeMap<u64, $item>) -> Option<$item> {
            let old = map.insert(N, item);
            if map.len() as u64 > N + 3 { map.remove(&(N + 1)) } else { old }
        }
        pub fn keep() {
            $(std::hint::black_box(around::<$n> as fn($item, &mut std::collections::BTreeMap<u64, $item>) -> Option<$item>);)*
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);

/// 112 bytes, 16-byte alignment. The tags 0x155 and 0x193 and the first free
/// tag, 0x1a2, are observed here; other variants are placeholders.
#[repr(u16)]
pub enum Error {
    First = 0,
    Boxed(Box<dyn Any + Send>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Unexpected(Option<String>) = 0x155,
    Outcome(u8) = 0x193,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

/// One-byte status. 0x25 is the first free value; the variants are placeholders.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Status { Question = 0, Market = 4, Last = 0x24 }

mod holders {
    use super::Address;
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

    #[derive(Clone, Copy)]
    pub struct Amount(pub u64, pub u64);

    pub struct Rows(VecDeque<(Address, Amount)>);

    impl IntoIterator for Rows {
        type Item = (Address, Amount);
        type IntoIter = vec_deque::IntoIter<(Address, Amount)>;
        fn into_iter(self) -> Self::IntoIter { self.0.into_iter() }
    }

    /// The holders of an outcome, as a tree or as rows.
    pub enum Holders { Tree(BTreeMap<Address, Amount>), Rows(Rows) }

    pub enum HoldersIter {
        Rows(vec_deque::IntoIter<(Address, Amount)>),
        Tree(btree_map::IntoIter<Address, Amount>),
    }

    impl IntoIterator for Holders {
        type Item = (Address, Amount);
        type IntoIter = HoldersIter;
        fn into_iter(self) -> HoldersIter {
            match self {
                Holders::Rows(rows) => HoldersIter::Rows(rows.into_iter()),
                Holders::Tree(tree) => HoldersIter::Tree(tree.into_iter()),
            }
        }
    }

    impl Iterator for HoldersIter {
        type Item = (Address, Amount);
        fn next(&mut self) -> Option<(Address, Amount)> {
            match self {
                HoldersIter::Rows(rows) => rows.next(),
                HoldersIter::Tree(tree) => tree.next(),
            }
        }
    }

    own_unit!(HoldersIter: 0 1 2 3 4 5 6 7 8 9 10 11);
}

mod ids {
    use std::hint::black_box;

    /// Stand-in for an ordered set of outcome ids.
    pub struct Ids([u64; 3]);

    impl Drop for Ids {
        /// Contract: 0x5242f10.
        #[inline(never)]
        fn drop(&mut self) {
            assert!(self.0[0] != black_box(77));
            self.0[1] = black_box(1);
        }
    }

    own_unit!(Ids: 0 1 2 3 4 5 6 7 8 9 10 11);
}

mod question {
    use super::ids::Ids;

    pub struct Question { name: String, text: String, word: u64, named: Ids, settled: Ids }

    own_unit!(Question: 0 1 2 3 4 5 6 7 8 9 10 11);
}

mod ev {
 use super::question::Question;
/// 152 bytes. The third variant is the one written here.
pub enum Update { Created(String, String, [u64; 13]), Removed(u64), Question(Question, u64) }

/// 712 bytes. Variant 7 carries an update; the others are placeholders.
#[repr(u64)]
pub enum Event { Words([u64; 88]) = 0, Text(String) = 1, Update(Update) = 7 }


 pub fn append(events: &mut Vec<Event>, updates: std::array::IntoIter<Update, 1>) { events.extend(updates.map(Event::Update)); }
 own_unit!(Event: 0 1 2 3 4 5 6 7 8 9 10 11);
}
use ev::{append, Event, Update};
#[repr(C)]
pub struct Spot([u64; 11]);

#[repr(C)]
pub struct Risk([u64; 16]);

/// `KIND` separates the two copies. Both have the same offsets.
#[repr(C)]
pub struct Exchange<const KIND: u64> {
    head: [u64; 16],
    spot: Spot,
    risk: Risk,
    rest: [u64; (0x2a8 - 0x158) / 8],
    unexpected: bool,
}

pub enum Payout { A, B, Fixed(u64), Full }

unsafe extern "Rust" {
    /// Contract: check that the outcome may join the question, 0x3c09590.
    fn check(risk: &Risk, question: u64, outcome: u64, spot: &Spot) -> Result<(), Error>;
    /// Contract: the holders to settle, or a code, 0x3bf4430.
    fn take_holders(spot: &Spot, question: u64, outcome: u64) -> Result<Holders, u8>;
    /// Contract: add the outcome and return the new question, or a code, 0x3c093d0.
    fn add_outcome(risk: &mut Risk, question: u64, outcome: u64) -> Result<Question, u8>;
    /// Contract: report an unexpected state at a source location, 0x4524e40.
    fn report(level: u8, at: &'static Location<'static>);
}

/// Contract: pay one holder, 0x5554170 and 0x5553c80.
#[inline(never)]
fn settle<const KIND: u64>(
    exchange: &mut Exchange<KIND>, user: &Address, outcome: u64, flag: bool, amount: Amount, payout: Payout,
) -> Result<(), Status> {
    black_box((user, outcome, flag, amount, &payout));
    exchange.head[0] += KIND;
    if black_box(exchange.head[0]) == 3 { Err(Status::Market) } else { Ok(()) }
}

/// Contract: publish events, 0x593be40 and 0x593cad0.
#[inline(never)]
fn publish<const KIND: u64>(events: Vec<Event>, exchange: &mut Exchange<KIND>) {
    black_box(&events);
    exchange.head[1] += KIND;
}

// --- the compared function --------------------------------------------------

#[track_caller]
fn unexpected<const KIND: u64>(exchange: &mut Exchange<KIND>) -> Error {
    exchange.unexpected = true;
    unsafe { report(4, Location::caller()) };
    Error::Unexpected(None)
}

fn holders_of<const KIND: u64>(exchange: &Exchange<KIND>, question: u64, outcome: u64) -> Result<Holders, u8> {
    let holders = unsafe { take_holders(&exchange.spot, question, outcome) }?;
    Ok(holders)
}

fn checked<const KIND: u64>(
    exchange: &Exchange<KIND>, question: u64, outcome: u64,
) -> Result<(Holders, u64, u64), Error> {
    let spot = &exchange.spot;
    unsafe { check(&exchange.risk, question, outcome, spot) }?;
    let holders = holders_of(exchange, question, outcome).map_err(|_| Error::Outcome(8))?;
    Ok((holders, question, outcome))
}

fn add<const KIND: u64>(exchange: &mut Exchange<KIND>, question: u64, outcome: u64) -> Result<Question, u8> {
    let question = unsafe { add_outcome(&mut exchange.risk, question, outcome) }?;
    Ok(question)
}

fn apply<const KIND: u64>(
    exchange: &mut Exchange<KIND>, checked: (Holders, u64, u64),
) -> Result<Question, Status> {
    let (holders, question, outcome) = checked;
    let question = add(exchange, question, outcome).map_err(|_| Status::Question)?;
    for (ref user, amount) in holders {
        settle(exchange, user, outcome, true, amount, Payout::Full)?;
    }
    Ok(question)
}

/// Add `outcome` to `question`, settle every holder and publish the question.
#[inline(never)]
fn question_outcome<const KIND: u64>(
    exchange: &mut Exchange<KIND>, question: u64, outcome: u64,
) -> Result<(), Error> {
    let applied;
    {
        let checked = checked(exchange, question, outcome)?;
        applied = apply(exchange, checked);
    }
    let Ok(updated) = applied else { return Err(unexpected(exchange)) };
    let mut events = Vec::new();
    append(&mut events, [Update::Question(updated, question)].into_iter());
    publish(events, exchange);
    Ok(())
}

own_unit!(Error: 0 1 2 3 4 5 6 7 8 9 10 11);

// --- callers ----------------------------------------------------------------

/// The compared function has direct callers only, and `settle` has others.
#[inline(never)]
fn first<const KIND: u64>(exchange: &mut Exchange<KIND>, user: &Address, word: u64) -> Result<(), Error> {
    question_outcome(exchange, word, word + 1)?;
    if settle(exchange, user, word, false, Amount(word, 1), Payout::Fixed(word)).is_err() {
        exchange.head[2] += word;
    }
    Ok(())
}

#[inline(never)]
fn second<const KIND: u64>(exchange: &mut Exchange<KIND>, user: &Address, word: u64) -> bool {
    let payout = if word > 9 { Payout::A } else { Payout::B };
    settle(exchange, user, word, word > 4, Amount(word, word), payout).is_ok()
        && question_outcome(exchange, word + 2, word).is_ok()
}

#[inline(never)]
fn third<const KIND: u64>(exchange: &mut Exchange<KIND>, user: &Address, request: &Request) -> u64 {
    match register_question(exchange, user, request) { Ok(id) => id, Err(_) => exchange.head[3] }
}

fn callers<const KIND: u64>() {
    black_box(third::<KIND> as fn(&mut Exchange<KIND>, &Address, &Request) -> u64);
    black_box(first::<KIND> as fn(&mut Exchange<KIND>, &Address, u64) -> Result<(), Error>);
    black_box(second::<KIND> as fn(&mut Exchange<KIND>, &Address, u64) -> bool);
}

#[derive(Clone, Copy)]
pub struct Request([u64; 6]);
pub struct Prepared(Question, u64, u64);
unsafe extern "Rust" {
    fn validate(risk: &Risk, user: &Address, req: Request, spot: &Spot) -> Result<Prepared, Error>;
    fn register(risk: &mut Risk, p: Prepared) -> (u64, Question);
}
#[inline(never)]
fn register_question<const KIND: u64>(ex: &mut Exchange<KIND>, user: &Address, req: &Request) -> Result<u64, Error> {
    let p = unsafe { validate(&ex.risk, user, *req, &ex.spot) }?;
    let (id, question) = unsafe { register(&mut ex.risk, p) };
    let mut events = Vec::new();
    append(&mut events, [Update::Question(question, id)].into_iter());
    publish(events, ex);
    Ok(id)
}

fn main() {
    callers::<1>();
    callers::<2>();
    keep();
    holders::keep();
    ids::keep();
    question::keep();
    ev::keep();
}
