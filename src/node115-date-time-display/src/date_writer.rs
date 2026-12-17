#![no_std]
use core::fmt::{self, Write};

// Index is twice the ordinal plus the common-year bit. Store the
// difference from the month and day fields, leaving indices 0 and 1 zero.
const fn calendar() -> [u8; 733] {
    let mut result = [0; 733];
    let mut common = 0;
    while common <= 1 {
        let lengths = [31, 29 - common, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut month = 1;
        let mut ordinal = 1;
        while month <= 12 {
            let mut day = 1;
            while day <= lengths[month - 1] {
                result[ordinal * 2 + common] = (64 * month + 2 * day - 2 * ordinal) as u8;
                ordinal += 1;
                day += 1;
            }
            month += 1;
        }
        common += 1;
    }
    result
}
static DELTA: [u8; 733] = calendar();
#[inline(always)]
fn digits(f: &mut &mut dyn Write, v: u8) -> fmt::Result {
    f.write_char((b'0' | v / 10) as char)?;
    f.write_char((b'0' | v % 10) as char)
}
/// Format the packed date word using its own common-year bit.
/// # Panics
/// An index above 732 triggers the observed bounds failure before any write.
#[unsafe(no_mangle)]
pub fn write_date(word: &u32, f: &mut &mut dyn Write) -> fmt::Result {
    let year = (*word as i32) >> 13;
    let index = (*word >> 3) & 1023;
    let md = index + DELTA[index as usize] as u32;
    if (0..10000).contains(&year) {
        let year = year as u16;
        let hi = year / 100;
        let lo = year % 100;
        digits(f, hi as u8)?;
        digits(f, lo as u8)?;
    } else {
        let args = format_args!("{year:+05}");
        fmt::write(*f, args)?;
    }
    f.write_char('-')?;
    digits(f, (md >> 6) as u8)?;
    f.write_char('-')?;
    digits(f, ((md >> 1) & 31) as u8)
}
