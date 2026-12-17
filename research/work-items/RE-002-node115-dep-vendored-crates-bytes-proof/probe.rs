use std::fmt::{Debug, Formatter, Result};
use bytes::Bytes;

#[no_mangle]
pub fn direct(value: &Bytes, out: &mut Formatter<'_>) -> Result {
    value.fmt(out)
}

#[no_mangle]
pub fn indirect(value: &&Bytes, out: &mut Formatter<'_>) -> Result {
    value.fmt(out)
}
