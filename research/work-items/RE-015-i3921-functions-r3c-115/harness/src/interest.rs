//! Interest history of a token, with amounts in whole tokens.
use crate::l1_map::L1Map;

pub use base::{SpotMeta, TokenIndex};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(pub std::num::NonZeroI32);

#[repr(C)]
pub struct Day {
    pub supply: u64,
    pub rate: f64,
    pub interest: u64,
    pub active: bool,
}

#[repr(C)]
pub struct DayOut {
    pub supply: f64,
    pub rate: f64,
    pub interest: f64,
    pub active: bool,
}

pub fn history(days: &L1Map<Date, Day>, token: &TokenIndex, meta: &SpotMeta) -> L1Map<Date, DayOut> {
    days.iter().map(|(date, day)| { let Day { supply, rate, interest, active } = *day; (*date, DayOut { supply: token.from_wei(meta, supply), rate, interest: token.from_wei(meta, interest), active }) }).collect()
}

/// Another user of the day iterator. Context only, not node code.
pub fn active_days(days: &L1Map<Date, Day>) -> u64 {
    let mut n = 0;
    for (_, day) in days.iter() {
        n += day.active as u64;
    }
    n
}
