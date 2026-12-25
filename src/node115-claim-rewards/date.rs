use core::fmt::{self, Write};
// Each ordinal has two entries. Bit 3 set selects a 28-day February.
// Adding the correction packs month at bit 6 and day at bit 1.

const fn corrections() -> [u8; 733] {
    let mut table = [0; 733];
    let mut kind = 0;
    while kind < 2 {
        let lengths = [31, 29 - kind, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut before = 0;
        let mut m = 0;
        while m < 12 {
            let mut day = 1;
            while day <= lengths[m] {
                table[2 * (before + day) + kind] = (64 * (m + 1) - 2 * before) as u8;
                day += 1;
            }
            before += lengths[m];
            m += 1;
        }
        kind += 1;
    }
    table
}
const ADJUST: [u8; 733] = corrections();
/// Packed event date word. Indices above 732 panic as in the target.
#[repr(transparent)]
pub struct LedgerDate(pub i32);

fn two(f: &mut fmt::Formatter<'_>, n: u8) -> fmt::Result {
    if n >= 100 {
        return Err(fmt::Error);
    }
    f.write_char(char::from(b'0' + n / 10))?;
    f.write_char(char::from(b'0' + n % 10))
}
impl fmt::Display for LedgerDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let year = self.0 >> 13;
        let index = (self.0 as usize >> 3) & 1023;
        let packed = index as u32 + u32::from(ADJUST[index]);
        if (0..10000).contains(&year) {
            let year = year as u16;
            two(f, (year / 100) as u8)?;
            two(f, (year % 100) as u8)?;
        } else {
            write!(f, "{year:+05}")?;
        }
        f.write_char('-')?;
        two(f, (packed >> 6) as u8)?;
        f.write_char('-')?;
        two(f, ((packed >> 1) & 31) as u8)
    }
}
