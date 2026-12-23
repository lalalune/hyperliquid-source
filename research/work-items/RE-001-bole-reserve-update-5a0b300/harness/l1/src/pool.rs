//! Records shared by the reserve updates. Names are placeholders, offsets are observed.
use hl_rv_qtys::{MathError, Units};

/// 32 bytes at pool + 64 (borrow) and pool + 96 (supply).
#[repr(C)]
pub struct Side {
    pub total: Units,
    pub cap: Units,
    pub user_cap: Units,
    pub index: u64,
}

/// 176 bytes. The first word carries the result niche (tag 2 means failure).
#[repr(C)]
pub struct Pool {
    first: Option<u64>,
    second: u64,
    pub cash: Units,
    rest: [u64; 4],
    sides: [Side; 2],
    other: [u64; 6],
}

impl Pool {
    pub fn side(&mut self, borrow: bool) -> &mut Side {
        if borrow {
            &mut self.sides[0]
        } else {
            &mut self.sides[1]
        }
    }
}

/// Moves cash into or out of the pool.
pub fn move_cash(cash: &mut Units, add: bool, n: Units) -> Result<(), MathError> {
    if add {
        cash.add_reported(n);
        Ok(())
    } else {
        cash.sub_checked(n)
    }
}

/// Only the byte at +10 is read, and only by the capped update.
#[repr(C)]
pub struct Flags {
    pub head: [u8; 10],
    pub skip_user_cap: bool,
    pub tail: [u8; 5],
}

#[repr(u8)]
pub enum Failure {
    Cash = 2,
    Cap = 3,
    Math = 12,
}

impl From<MathError> for Failure {
    fn from(_: MathError) -> Self {
        Self::Math
    }
}

const _: () = {
    assert!(std::mem::size_of::<Pool>() == 176);
    assert!(std::mem::size_of::<Result<Pool, MathError>>() == 176);
    assert!(std::mem::size_of::<Result<Pool, Failure>>() == 176);
    assert!(std::mem::offset_of!(Pool, cash) == 24);
    assert!(std::mem::offset_of!(Pool, sides) == 64);
    assert!(std::mem::offset_of!(Flags, skip_user_cap) == 10);
};
