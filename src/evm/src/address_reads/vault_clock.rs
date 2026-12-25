//! Time-of-day stage of #115 vault lockup, ELF VAs 0x44acf1e and 0x162a9a0.
use std::time::Duration;

/// Return the updated clock and whole-day displacement in seconds.
pub fn advance_clock(time: &[u32; 2], duration: Duration) -> ([u32; 2], i64) {
    let n = duration.as_nanos().min(i64::MAX as u128) as i64;
    add_clock(time, n / 1_000_000_000, (n % 1_000_000_000) as i32)
}
const BILLION: i32 = 1_000_000_000;
/// Clock fields are seconds of day and nanoseconds (up to 1,999,999,999
/// in a leap second). Pass a floor second count and nonnegative fraction
/// below one billion, with total displacement representable in signed ns.
pub fn add_clock(time: &[u32; 2], seconds: i64, nanos: i32) -> ([u32; 2], i64) {
    let mut sec = time[0] as i64;
    let mut ns = time[1] as i32;
    let adjust = (seconds < 0) & (nanos > 0);
    let offset = seconds.wrapping_add(adjust as i64);
    let fraction = if adjust {
        nanos.wrapping_sub(BILLION)
    } else {
        nanos
    };
    if ns >= BILLION {
        if offset > 0 || (fraction > 0 && ns >= 2 * BILLION - fraction) {
            ns -= BILLION;
        } else if offset < 0 {
            ns -= BILLION;
            sec += 1;
        } else {
            return ([sec as u32, (ns + fraction) as u32], 0);
        }
    }
    sec += offset;
    ns += fraction;
    if ns < 0 {
        sec -= 1;
        ns += BILLION;
    } else if ns >= BILLION {
        sec += 1;
        ns -= BILLION;
    }
    let rem = sec % 86400;
    let within = rem + if rem < 0 { 86400 } else { 0 };
    ([within as u32, ns as u32], sec - within)
}
