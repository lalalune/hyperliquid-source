#![no_std]

use core::fmt::{self, Write};
use stamp_writer::Stamp;

/// Date arm for the nonnegative displacement from a 600-second clock shift.
/// The bounded displacement fits even for a raw u32 seconds word.
fn advance(date: u32, days: u32) -> u32 {
    let ordinal = (date >> 4) & 511;
    let next = ordinal + days;
    let length = 366 - ((date >> 3) & 1);
    if (1..=length).contains(&next) {
        return (date & !0x1ff0) | (next << 4);
    }

    // Off the fast path the target reconstructs flags from the real year.
    // Convert to CE days to share the independent calendar constructor.
    let year = (date as i32) >> 13;
    let y = year.rem_euclid(400);
    let start = y * 365 + (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400;
    let within = (start as u32 + ordinal) - 1;
    let ce = year.div_euclid(400) * 146097 + (within + days) as i32 - 365;
    node115_daycount_date::node115_date_from_ce_days(ce)
}

/// Cutoff for the initial state check. Build with checked arithmetic.
/// A zero ordinal in a cycle's first year can underflow in the date helper.
pub fn cutoff(state: &Stamp) -> Stamp {
    let (clock, displacement) = clock_shift::shift_clock(&state.clock, 600, 0);
    let date = advance(state.date, (displacement / 86400) as u32);
    if date == 0 {
        Stamp {
            date: 0x7fffd6de,
            clock: [86399, 999999999],
        }
    } else {
        Stamp { date, clock }
    }
}

/// Return the original stamp argument for the diagnostic on strict expiry.
/// The caller supplies the clock sample; no system clock or state I/O here.
pub fn expired<'a>(state: &'a Stamp, now: &Stamp) -> Option<&'a Stamp> {
    let limit = cutoff(state);
    ((limit.date as i32, limit.clock) < (now.date as i32, now.clock)).then_some(state)
}

/// Render the two observed substitutions. Sink errors are propagated to the
/// harness, without assuming how the enclosing diagnostic handles failure.
pub fn diagnostic(state: &Stamp, f: &mut &mut dyn Write) -> fmt::Result {
    f.write_str(
        "use an abci state within 600 seconds to ensure node_ips are up to date. abci_state_time=",
    )?;
    stamp_writer::write_stamp(state, f)
}
