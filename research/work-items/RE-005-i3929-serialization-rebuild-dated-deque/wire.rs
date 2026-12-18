// MIT. Complete calendar projection replacing the earlier sequence harness's
// arithmetic stand-in. Field names are descriptive; no application identity.
use bincode::enc::{Encode, Encoder};
use bincode::error::EncodeError;
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Dt { pub d: i32, pub s: u32, pub f: u32 }
impl Dt {
    #[inline(always)]
    pub fn seconds(&self) -> i64 {
        let year = self.d >> 13;
        let ordinal = ((self.d as u32 >> 4) & 511) as i32;
        let mut y = year - 1;
        let mut days = 0;
        if y < 0 {
            let cycles = 1 + (-y) / 400;
            y += cycles * 400;
            days = -146_097 * cycles;
        }
        let century = y / 100;
        days += ((y * 1461) >> 2) - century + (century >> 2);
        days += ordinal;
        (days - 719_163) as i64 * 86_400 + self.s as i64
    }
}
impl Encode for Dt {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let seconds = self.seconds();
        let zigzag = if seconds < 0 { !(seconds as u64) * 2 + 1 } else { (seconds as u64) * 2 };
        zigzag.encode(e)?;
        self.f.encode(e)?;
        Ok(())
    }
}
