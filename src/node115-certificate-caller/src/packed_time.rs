//! RE-008-node115-consensus-writer-depth. Node #115, Linux x86-64,
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
use super::Timestamp;

impl Timestamp {
    /// Project the three native calendar words used by the block signing
    /// writers at 0x4ecaba0, 0x4ecacb0 and 0x4ecaa90. The low 32 bits
    /// contain the signed year, ordinal and flags. The high 32 bits hold
    /// seconds since midnight. The final word is passed through unchanged.
    ///
    /// The writers assume a constructed calendar value. This projection
    /// deliberately ignores the flag nibble and performs no date validation.
    #[inline(always)]
    pub const fn from_packed_calendar(date_and_seconds: u64, nanos: u32) -> Self {
        let date = date_and_seconds as i32;
        let year = date >> 13;
        let ordinal = ((date as u32 >> 4) & 0x1ff) as i32;
        let mut y = year - 1;
        let mut days = 0;
        // Move BCE years forward by whole Gregorian cycles so the
        // subsequent century division always has a nonnegative dividend.
        if y < 0 {
            let cycles = 1 + (-y) / 400;
            y += cycles * 400;
            days = -146_097 * cycles;
        }
        let century = y / 100;
        days += ((y * 1461) >> 2) - century + (century >> 2);
        days = ordinal + days;
        let seconds = (date_and_seconds >> 32) as i64 + (days - 719_163) as i64 * 86_400;
        Self { seconds, nanos }
    }
}
