#![no_std]

use stamp_writer::Stamp;

/// Subtract a duration expressed in floor seconds and residue in 0..1e9.
/// Use checked arithmetic as in shift_clock. On range failure the target
/// writes only the zero date word, leaving both output clock words alone.
pub fn subtract(out: &mut Stamp, input: &Stamp, seconds: i64, residue: i32) {
    let (borrow, fraction) = if residue == 0 {
        (0, 0)
    } else {
        (1, 1_000_000_000 - residue)
    };
    let delta = -seconds - borrow;
    let (clock, displacement) = clock_shift::shift_clock(&input.clock, delta, fraction);
    let magnitude = displacement.checked_abs().unwrap();
    // The second guard is stricter than the millisecond limit. Since
    // displacement is day-aligned, division and checked narrowing suffice.
    let date = if magnitude > i64::MAX / 1000 {
        0
    } else if let Ok(days) = i32::try_from(displacement / 86400) {
        signed_days::shift_date(input.date, days)
    } else {
        0
    };
    out.date = date;
    if date != 0 {
        out.clock = clock;
    }
}
