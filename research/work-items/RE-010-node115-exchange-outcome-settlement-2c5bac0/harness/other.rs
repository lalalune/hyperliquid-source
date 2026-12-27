//! Types and callees that node #115 keeps in other crates. The two callees are stand-ins: only their interfaces are modelled.
#![allow(dead_code)]
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

pub fn is_zero(user: &Address) -> bool {
    let zero = Address([0; 20]);
    user.0[..] == zero.0[..]
}

#[repr(u16)]
pub enum Error {
    Zero = 0,
    Rejected = 0x155,
    Invalid(&'static str) = 0x191,
    /// Sets the 0x70-byte size and the highest tag, so that `Ok` is 0x1a2.
    Other([u16; 3], [u64; 13]) = 0x1a1,
}

pub type Questions = [u64; 8];

/// Stand-in for the fallback outcome of a question (0x3c08e50).
#[inline(never)]
pub fn fallback(questions: &Questions, outcome: u64, price: f64) -> Result<Option<u64>, Error> {
    match black_box(questions)[0] {
        0 => Ok(if price > 0.5 { None } else { Some(3) }),
        1 => Ok(Some(black_box(outcome))),
        2 => Err(Error::Rejected),
        3 => Err(Error::Other([1; 3], black_box([questions[1]; 13]))),
        _ => panic!(),
    }
}

/// Stand-in for the diagnostic event (0x4524e40).
#[inline(never)]
pub fn event(level: u8, at: &'static Location<'static>) {
    assert!(*black_box(&level) != 9);
    black_box(at);
}
