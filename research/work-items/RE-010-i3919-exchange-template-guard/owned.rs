//! MIT. Node #115 owned name and description validation.
#[allow(dead_code)]
#[path = "../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"]
mod support;
use std::mem::MaybeUninit;

pub struct Pair(String, String);

// Only the length at result +24 is written for this failure.
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);

#[repr(u16)]
pub enum Decision {
    Other = 0,
    TooLong(Excess) = 0x158,
    Wide([u128; 6]) = 0x1a1,
    Accepted(Pair) = 0x1a2,
}

#[repr(u8)]
enum Checked {
    Valid(String),
    Invalid(usize),
}

fn bounded(s: String, limit: usize) -> Checked {
    if s.len() > limit {
        return Checked::Invalid(s.len());
    }
    Checked::Valid(s)
}

fn invalid(n: usize) -> Decision {
    Decision::TooLong(Excess(MaybeUninit::uninit(), n))
}

#[unsafe(no_mangle)]
pub fn check_pair(pair: Pair) -> Decision {
    let Pair(name, description) = pair;
    let name = match bounded(name, 100) {
        Checked::Valid(s) => s,
        Checked::Invalid(n) => return invalid(n),
    };
    let description = match bounded(description, 3000) {
        Checked::Valid(s) => s,
        Checked::Invalid(n) => return invalid(n),
    };
    Decision::Accepted(Pair(name, description))
}
