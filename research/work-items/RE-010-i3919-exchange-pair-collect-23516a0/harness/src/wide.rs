//! Child pairs: two wrapped Strings, cloned and length-checked (see RE-010-i3919-exchange-child-fold).
use std::hint::black_box;
use std::mem::MaybeUninit;
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(Excess) = 0x158,
    Wide([u128; 6]) = 417,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
#[derive(Clone)]
pub struct Pair(pub String, pub String);
fn bounded(value: String, limit: usize) -> Result<String, Error> {
    if value.len() > limit {
        Err(Error::TooLong(Excess(MaybeUninit::uninit(), value.len())))
    } else {
        Ok(value)
    }
}
fn check(Pair(name, description): Pair) -> Result<Pair, Error> {
    Ok(Pair(bounded(name, 100)?, bounded(description, 3000)?))
}
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
#[inline(never)]
pub fn produce(rows: &[Pair]) -> Result<Vec<Pair>, Error> {
    rows.iter().map(|row| check(row.clone())).collect()
}
