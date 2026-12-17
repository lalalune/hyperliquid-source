#![no_std]
use core::fmt::{Debug, Formatter, Result};

#[no_mangle]
pub fn word(value: &usize, out: &mut Formatter<'_>) -> Result {
    value.fmt(out)
}

#[no_mangle]
pub fn narrow(value: &u32, out: &mut Formatter<'_>) -> Result {
    value.fmt(out)
}
