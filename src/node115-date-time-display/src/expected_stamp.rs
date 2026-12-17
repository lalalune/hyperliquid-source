#![no_std]
use core::fmt;
use serde_core::de::Expected;

/// Expectation passed by the timestamp reader on a type mismatch.
pub struct Stamp;

impl Expected for Stamp {
    #[inline(never)]
    #[unsafe(export_name = "foundation_expected_stamp")]
    fn fmt(&self, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
        writer.write_str("a formatted date and time string")
    }
}

pub fn expected() -> &'static dyn Expected {
    &Stamp
}
