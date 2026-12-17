#![no_std]
use core::fmt::{self, Write};

#[inline(always)]
fn pair(f: &mut &mut dyn Write, v: u8) -> fmt::Result {
    if v > 99 {
        return Err(fmt::Error);
    }
    f.write_char((b'0' + v / 10) as char)?;
    f.write_char((b'0' + v % 10) as char)
}
/// Write raw seconds and nanoseconds as observed at node 115 VA 0x162a760.
/// Hours narrow before the two-digit check. Subtract the leap flag once,
/// even for noncanonical inputs. This formatter does no constructor validation.
#[unsafe(no_mangle)]
pub fn write_clock(words: &[u32; 2], f: &mut &mut dyn Write) -> fmt::Result {
    let [s, n] = *words;
    let leap = n >= 1_000_000_000;
    let sec = s % 60 + leap as u32;
    let hours = (s / 3600) as u8;
    let minutes = s / 60 % 60;
    let fraction = if leap { n - 1_000_000_000 } else { n };
    pair(f, hours)?;
    f.write_char(':')?;
    pair(f, minutes as u8)?;
    f.write_char(':')?;
    pair(f, sec as u8)?;
    if fraction == 0 {
        Ok(())
    } else if fraction % 1_000_000 == 0 {
        fmt::write(*f, format_args!(".{:03}", fraction / 1_000_000))
    } else if fraction % 1_000 == 0 {
        fmt::write(*f, format_args!(".{:06}", fraction / 1_000))
    } else {
        fmt::write(*f, format_args!(".{fraction:09}"))
    }
}
