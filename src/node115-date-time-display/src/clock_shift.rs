#![no_std]

const UNIT: i32 = 1_000_000_000;

/// Shift a clock by floor seconds and a nonnegative fractional residue (< 1e9).
/// Returns clock words and whole-day displacement in seconds, in memory order.
/// Like the observed function, expects overflow checks enabled.
#[unsafe(no_mangle)]
pub fn shift_clock(clock: &[u32; 2], seconds: i64, residue: i32) -> ([u32; 2], i64) {
    let mut s = i64::from(clock[0]);
    let mut n = clock[1] as i32;
    let borrow = (seconds < 0) & (residue > 0);
    // The adjustment only increments negative seconds, so it cannot overflow.
    let delta = seconds.wrapping_add(i64::from(borrow));
    let fraction = if borrow { residue - UNIT } else { residue };
    if n >= UNIT {
        if delta > 0 || (fraction > 0 && n >= 2 * UNIT - fraction) {
            n -= UNIT;
        } else if delta < 0 {
            n -= UNIT;
            s += 1;
        } else {
            return ([s as u32, (n + fraction) as u32], 0);
        }
    }
    s += delta;
    n += fraction;
    if n < 0 {
        s -= 1;
        n += UNIT;
    } else if n >= UNIT {
        s += 1;
        n -= UNIT;
    }
    let tail = s % 86400;
    let time = tail + ((tail >> 63) & 86400);
    ([time as u32, n as u32], s - time)
}
