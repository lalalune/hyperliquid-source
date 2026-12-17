#![no_std]
use core::fmt::{self, Write};
/// Observed formatter input layout. Use a date index below 733.
#[repr(C)]
pub struct Stamp {
    pub date: u32,
    pub clock: [u32; 2],
}
#[unsafe(no_mangle)]
pub fn write_stamp(value: &Stamp, f: &mut &mut dyn Write) -> fmt::Result {
    date_writer::write_date(&value.date, f)?;
    f.write_char(' ')?;
    clock_writer::write_clock(&value.clock, f)
}
