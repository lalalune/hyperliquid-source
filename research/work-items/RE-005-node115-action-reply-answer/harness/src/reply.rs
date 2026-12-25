//! Reply of an action and its public form.
use crate::error::*;
use chrono::{DateTime, Utc};

/// The pair is laid out first (16 bytes), the time behind it.
pub struct Timed { pub pair: (u64, u64), pub time: DateTime<Utc> }
/// The time is stored first, then the pair.
pub struct TimedAnswer { pub time: u64, pub pair: (u64, u64) }

/// Three words that are copied unchanged.
pub type Totals = [u64; 3];

#[allow(dead_code)]
pub enum Reply {
    Orders(Vec<Result<Placed, Error>>),
    Cancels(Vec<Result<(), Error>>),
    Address([u8; 20]),
    Totals(Totals),
    Amount(Result<u64, Error>),
    Done(Result<(), Error>),
    Id(u64),
    Account([u8; 20]),
    Second(u64),
    Third(u64),
    Flag(bool),
    Hash([u8; 32]),
    Triple(Totals),
    Timed(Timed),
    Default,
}
#[allow(dead_code)]
pub enum Answer {
    Orders(Vec<Status>),
    Cancels(Vec<Option<String>>),
    Address([u8; 20]),
    Totals(Totals),
    Amount(Result<u64, String>),
    Done(Result<(), String>),
    Id(u64),
    Account([u8; 20]),
    Second(u64),
    Third(u64),
    Flag(bool),
    Hash([u8; 32]),
    Triple(Totals),
    Timed(TimedAnswer),
    Default,
}
impl Reply {
    #[inline(never)]
    pub fn answer(self, short: bool) -> Answer {
        match self {
            Reply::Orders(rows) => Answer::Orders(statuses(rows, short)),
            Reply::Cancels(rows) => Answer::Cancels(failures(rows, short)),
            Reply::Address(x) => Answer::Address(x),
            Reply::Totals(x) => Answer::Totals(x),
            Reply::Amount(x) => { let _guard = Quiet; let y = amount(x, short); Answer::Amount(y) }
            Reply::Done(x) => { let _guard = Quiet; let y = done(x, short); Answer::Done(y) }
            Reply::Id(x) => Answer::Id(x),
            Reply::Account(x) => Answer::Account(x),
            Reply::Second(x) => Answer::Second(x),
            Reply::Third(x) => Answer::Third(x),
            Reply::Flag(x) => Answer::Flag(x),
            Reply::Hash(x) => Answer::Hash(x),
            Reply::Triple(x) => Answer::Triple(x),
            Reply::Timed(x) => { let y = timed(x); Answer::Timed(y) }
            Reply::Default => Answer::Default,
        }
    }
}
