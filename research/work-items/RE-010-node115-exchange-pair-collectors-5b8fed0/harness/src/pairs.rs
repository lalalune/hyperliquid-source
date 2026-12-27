//! Rows of a name of at most 100 bytes and a description of at most 3,000 bytes.
use std::hint::black_box;
use std::mem::MaybeUninit;

/// The length follows a word that the node leaves unset.
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);

/// 112 bytes with a tag of two bytes; `Result` uses 0x1a2 for `Ok`. Other variants are stand-ins.
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(Excess) = 0x158,
    Wide([u128; 6]) = 417,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

fn bounded(value: String, limit: usize) -> Result<String, Error> {
    if value.len() > limit {
        Err(Error::TooLong(Excess(MaybeUninit::uninit(), value.len())))
    } else {
        Ok(value)
    }
}

pub fn check((name, description): (String, String)) -> Result<(String, String), Error> {
    Ok((bounded(name, 100)?, bounded(description, 3000)?))
}

pub mod first {
    use super::*;
    #[inline(never)]
    pub fn checked(rows: &[(String, String)]) -> Result<Vec<(String, String)>, Error> {
        rows.iter().map(|row| check(row.clone())).collect()
    }
}
pub mod second {
    use super::*;
    #[inline(never)]
    pub fn checked(rows: &[(String, String)]) -> Result<Vec<(String, String)>, Error> {
        rows.iter().map(|row| check(row.clone())).collect()
    }
}
