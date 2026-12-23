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
