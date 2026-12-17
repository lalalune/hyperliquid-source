#![no_std]

use node115_daycount_date::node115_date_from_ce_days;

/// Reconstruct the 16-byte destination writes of #115 at 0x3d4f490.
/// The callback supplies the opaque word made by the error helper for the
/// original milliseconds. Unwritten bytes retain their caller-provided values.
pub fn write_millis_date(out: &mut [u8; 16], millis: u64, make_error: impl FnOnce(u64) -> u64) {
    const MILLIS_PER_DAY: u64 = 86_400_000;
    const EPOCH_DAY: u64 = 719_163;
    let days = millis / MILLIS_PER_DAY;
    if days <= i32::MAX as u64 - EPOCH_DAY {
        let packed = node115_date_from_ce_days((days + EPOCH_DAY) as i32);
        if packed != 0 {
            let seconds = (millis / 1000 % 86_400) as u32;
            let nanos = (millis % 1000) as u32 * 1_000_000;
            out[0..2].copy_from_slice(&0x1a2u16.to_le_bytes());
            out[4..8].copy_from_slice(&packed.to_le_bytes());
            out[8..12].copy_from_slice(&seconds.to_le_bytes());
            out[12..16].copy_from_slice(&nanos.to_le_bytes());
            return;
        }
    }
    let word = make_error(millis);
    out[0..2].copy_from_slice(&0x89u16.to_le_bytes());
    out[8..16].copy_from_slice(&word.to_le_bytes());
}
