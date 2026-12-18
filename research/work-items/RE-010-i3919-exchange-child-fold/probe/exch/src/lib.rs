//! MIT. Static node #115 child-pair validation.
extern crate base;
use std::mem::MaybeUninit;
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(Excess) = 0x158,
    Wide([u128; 6]) = 417,
}
unsafe extern "Rust" {
    fn discard(error: &mut Error);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { discard(self) }
    }
}
#[derive(Clone)]
pub struct Text(pub String);
#[derive(Clone)]
pub struct Pair(pub Text, pub Text);
fn bounded(value: Text, limit: usize) -> Result<Text, Error> {
    if value.0.len() > limit {
        Err(Error::TooLong(Excess(MaybeUninit::uninit(), value.0.len())))
    } else {
        Ok(value)
    }
}
fn check(Pair(name, description): Pair) -> Result<Pair, Error> {
    Ok(Pair(bounded(name, 100)?, bounded(description, 3000)?))
}
#[unsafe(no_mangle)]
pub fn children(rows: &[Pair]) -> Result<Vec<Pair>, Error> {
    rows.iter().map(|row| check(row.clone())).collect()
}
