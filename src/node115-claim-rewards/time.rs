use core::fmt::{self, Write};
/// Event time words at +236. Leap seconds use nanoseconds above 999,999,999.
#[repr(C)]
pub struct LedgerTime {
    pub seconds: u32,
    pub nanos: u32,
}
fn pair(f: &mut fmt::Formatter<'_>, n: u8) -> fmt::Result {
    if n >= 100 {
        return Err(fmt::Error);
    }
    f.write_char(char::from(b'0' + n / 10))?;
    f.write_char(char::from(b'0' + n % 10))
}
impl fmt::Display for LedgerTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.seconds;
        let hours = secs / 3600;
        let minutes = secs / 60 % 60;
        let extra = self.nanos >= 1_000_000_000;
        let seconds = secs % 60 + u32::from(extra);
        let fraction = if extra {
            self.nanos - 1_000_000_000
        } else {
            self.nanos
        };
        pair(f, hours as u8)?;
        f.write_char(':')?;
        pair(f, minutes as u8)?;
        f.write_char(':')?;
        pair(f, seconds as u8)?;
        if fraction == 0 {
            Ok(())
        } else if fraction % 1_000_000 == 0 {
            write!(f, ".{:03}", fraction / 1_000_000)
        } else if fraction % 1000 == 0 {
            write!(f, ".{:06}", fraction / 1000)
        } else {
            write!(f, ".{fraction:09}")
        }
    }
}

impl LedgerTime {
    /// Add a signed duration represented by floor seconds and a nonnegative
    /// fraction below 1e9. The second result is the offset in whole-day seconds.
    /// Inputs must be valid time words and the arithmetic must fit i64.
    pub fn shift(&self, seconds: i64, nanos: i32) -> (Self, i64) {
        const SECOND: i32 = 1_000_000_000;
        let mut sec = i64::from(self.seconds);
        let mut ns = self.nanos as i32;
        let negative_fraction = (seconds < 0) & (nanos > 0);
        let whole = seconds.wrapping_add(i64::from(negative_fraction));
        let fraction = if negative_fraction {
            nanos.wrapping_sub(SECOND)
        } else {
            nanos
        };
        if ns >= SECOND {
            if whole > 0 || (fraction > 0 && ns >= 2 * SECOND - fraction) {
                ns -= SECOND;
            } else if whole < 0 {
                ns -= SECOND;
                sec += 1;
            } else {
                return (
                    Self {
                        seconds: self.seconds,
                        nanos: (ns + fraction) as u32,
                    },
                    0,
                );
            }
        }
        sec += whole;
        ns += fraction;
        if ns < 0 {
            sec -= 1;
            ns += SECOND;
        } else if ns >= SECOND {
            sec += 1;
            ns -= SECOND;
        }
        let remainder = sec % 86400;
        let day_second = remainder + if remainder < 0 { 86400 } else { 0 };
        (
            Self {
                seconds: day_second as u32,
                nanos: ns as u32,
            },
            sec - day_second,
        )
    }
}
