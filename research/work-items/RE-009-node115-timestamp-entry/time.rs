#![forbid(unsafe_code)]
use root_writers::Writer;
use std::io::Write;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Stamp {
    pub date_and_seconds: [u8; 8],
    pub nanos: u32,
}

impl Stamp {
    #[inline(always)]
    fn epoch(packed: i32, seconds: u32) -> i64 {
        // Shift nonpositive years by complete Gregorian cycles. Each
        // shifted year fits i32 even at the signed 19-bit endpoints.
        let mut years = (packed >> 13) - 1;
        let ordinal = ((packed as u32 >> 4) & 511) as i32;
        let mut adjust = 0;
        if years < 0 {
            let cycles = (-years) / 400 + 1;
            years += cycles * 400;
            adjust = -(cycles * 146_097);
        }
        let hundreds = years / 100;
        let days = ordinal + adjust + ((years * 1461) >> 2) - hundreds + (hundreds >> 2);
        i64::from(days - 719_163) * 86_400 + i64::from(seconds)
    }
}
#[inline(always)]
fn append(out: &mut Writer, data: &[u8]) {
    if let Err(e) = out.write_all(data) {
        eprintln!("hash error: {e}");
    }
}
#[inline]
pub fn write_time(packed: i32, out: &mut Writer, seconds: u32, nanos: u32) {
    append(out, &Stamp::epoch(packed, seconds).to_le_bytes());
    append(out, &nanos.to_le_bytes());
}
