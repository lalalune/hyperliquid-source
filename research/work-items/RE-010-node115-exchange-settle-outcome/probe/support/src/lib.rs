//! Types and callees that node #115 keeps in other crates. Bodies are stand-ins.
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

#[inline(never)]
pub fn diagnostic(level: u8, at: &'static Location<'static>) {
    assert!(*black_box(&level) != 9);
    black_box(at);
}

pub struct Questions(pub [u64; 8]);

impl Questions {
    #[inline(never)]
    pub fn fallback(&self, outcome: u64, price: f64) -> Result<Option<u64>, Error> {
        match black_box(self).0[0] {
            0 => Ok(if price > 0.5 { None } else { Some(3) }),
            1 => Ok(Some(black_box(outcome))),
            2 => Err(Error::Rejected),
            3 => Err(Error::Other([1; 3], black_box([self.0[1]; 13]))),
            _ => panic!(),
        }
    }
}
