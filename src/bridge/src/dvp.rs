//! MessagePack bytes of the Bridge2 `dvp` member (state +0x60) on node #115.
//!
//! Grounded in `research/work-items/RE-011-i3917-bridge-dvp-rmp`: the state serializer `0x44d2370`
//! writes the key `dvp` and calls the sequence writer `0x413b940` with state +0x60 (`0x44d259c`).
//! `0x413b940` writes an array header with the element count, then every 80-byte record in logical
//! deque order (the slice from the head, then the wrapped slice). Each record is a two-element tuple
//! (`0x41abee0`): the time stored at record +0 and the `EthEventId` stored at record +0x10. The time
//! is written as one string, the chrono `NaiveDate` Debug text, `T`, and the `NaiveTime` Debug text
//! (`0x41b0a80`). The tuple header is `0x92` in both serializer modes. Only the `EthEventId` changes
//! between the named (map) and compact (array) modes.

use std::collections::VecDeque;
use std::fmt::Write;
use std::time::Duration;

use crate::eth_event::{put_array_len, put_str};
use crate::{BridgeTime, EthEventId};

/// One `dvp` record: the time at record +0 and the event id at record +0x10 (80 bytes in #115).
pub type DvpRecord = (BridgeTime, EthEventId);

/// Days before each month in a common year and in a leap year.
const MONTH_STARTS: [[u32; 13]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366],
];

/// Text #115 writes for a time: the date word is the chrono 0.4.38 packed date (`year << 13 |
/// ordinal << 4 | flags`, flag bit 8 marks a common year), then seconds of the day and the
/// fraction (a fraction of at least 10^9 is a leap second). `None` when the words do not hold a
/// time of day or an ordinal of that year; #115 never stores such a value.
pub fn time_text(time: &BridgeTime) -> Option<String> {
    let packed = time.days_or_signed;
    let year = packed >> 13;
    let ordinal = ((packed >> 4) & 0x1ff) as u32;
    let starts = &MONTH_STARTS[usize::from(packed & 8 == 0)];
    if ordinal == 0 || ordinal > starts[12] || time.secs >= 86_400 || time.nanos >= 2_000_000_000 {
        return None;
    }
    let month = starts.iter().rposition(|&start| start < ordinal)?;
    let day = ordinal - starts[month];
    let mut text = String::with_capacity(32);
    if (0..=9999).contains(&year) {
        write!(text, "{year:04}").ok()?;
    } else {
        write!(text, "{year:+05}").ok()?;
    }
    let (second, nanos) = if time.nanos >= 1_000_000_000 {
        (time.secs % 60 + 1, time.nanos - 1_000_000_000)
    } else {
        (time.secs % 60, time.nanos)
    };
    write!(
        text,
        "-{:02}-{:02}T{:02}:{:02}:{:02}",
        month + 1,
        day,
        time.secs / 3600,
        time.secs / 60 % 60,
        second
    )
    .ok()?;
    if nanos == 0 {
    } else if nanos % 1_000_000 == 0 {
        write!(text, ".{:03}", nanos / 1_000_000).ok()?;
    } else if nanos % 1_000 == 0 {
        write!(text, ".{:06}", nanos / 1_000).ok()?;
    } else {
        write!(text, ".{nanos:09}").ok()?;
    }
    Some(text)
}

/// The last time chrono can hold, 262142-12-31T23:59:59.999999999 (.rodata `0x4679d0`).
const MAX_TIME: BridgeTime = BridgeTime::new(0x7fff_d6de, 86_399, 999_999_999);
const SECOND: u64 = 1_000_000_000;

/// Days from 0000-01-01 to the first day of a year.
fn year_start(year: i64) -> i64 {
    365 * year + (year + 3).div_euclid(4) - (year + 99).div_euclid(100) + (year + 399).div_euclid(400)
}

/// The delay in nanoseconds (`0x15ed960`, then the clamp at `0x57f2690`): 0 for a negative delay
/// or NaN, and also from about 1.8e302 up, where the delay in microseconds is no finite number.
fn delay_nanos(delay: f64) -> u64 {
    const LIMIT: u64 = i64::MAX as u64;
    match Duration::try_from_secs_f64(delay) {
        Ok(delay) => u64::try_from(delay.as_nanos()).map_or(LIMIT, |nanos| nanos.min(LIMIT)),
        Err(_) if delay > 0.0 && (delay * 1e6).is_finite() => LIMIT,
        Err(_) => 0,
    }
}

/// `0x57f2610`: the first block time at which a record of `time` leaves the `dvp` ring when `dvpd`
/// is `delay` seconds. A leap second is left only by a delay that reaches its end.
pub fn matures_at(time: &BridgeTime, delay: f64) -> BridgeTime {
    let delay = delay_nanos(delay);
    let mut nanos = u64::from(time.nanos);
    if nanos >= SECOND {
        if delay < 2 * SECOND - nanos {
            return BridgeTime { nanos: time.nanos + delay as u32, ..*time };
        }
        nanos -= SECOND;
    }
    let nanos = nanos + delay % SECOND;
    let seconds = u64::from(time.secs) + delay / SECOND + nanos / SECOND;
    let year = i64::from(time.days_or_signed >> 13);
    let ordinal = i64::from((time.days_or_signed >> 4) & 0x1ff);
    let day = year_start(year) + ordinal - 1 + (seconds / 86_400) as i64;
    let mut year = day.div_euclid(366);
    while year_start(year) > day {
        year -= 1;
    }
    while year_start(year + 1) <= day {
        year += 1;
    }
    if year > 262_142 {
        return MAX_TIME;
    }
    let start = year_start(year);
    let common = if year_start(year + 1) - start == 365 { 8 } else { 0 };
    let flags = common | ((start + 3).rem_euclid(7) + 1);
    let date = year << 13 | (day - start + 1) << 4 | flags;
    BridgeTime::new(date as i32, (seconds % 86_400) as u32, (nanos % SECOND) as u32)
}

/// Append the `dvp` value as `0x413b940` writes it (`named` is the serializer's struct-map flag).
/// `None` when a time has no text (see [`time_text`]); `out` is then left unchanged. Counts above
/// `u32::MAX` take another path in #115 (an owned buffer); they are not modelled and refused.
pub fn encode_dvp_msgpack(records: &VecDeque<DvpRecord>, named: bool, out: &mut Vec<u8>) -> Option<()> {
    let count = u32::try_from(records.len()).ok()?;
    let mut bytes = Vec::with_capacity(5 + records.len() * 192);
    put_array_len(&mut bytes, count);
    for (time, event) in records {
        bytes.push(0x92);
        put_str(&mut bytes, time_text(time)?.as_bytes());
        event.encode_msgpack(named, &mut bytes);
    }
    out.extend_from_slice(&bytes);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_delay_is_identity_for_negative_years() {
        // 1 Jan of year -1000: packed = (-1000 << 13) | (1 << 4) | 9.
        // The div_euclid(366) year estimate overshoots to -998 for this
        // day, so without a downward correction the written ordinal is
        // -729 and the packed date is corrupt.
        let time = BridgeTime::new(-8_191_975, 0, 0);
        assert_eq!(time_text(&time).as_deref(), Some("-1000-01-01T00:00:00"));
        assert_eq!(matures_at(&time, 0.0), time);
        let next = matures_at(&time, 86_400.0);
        assert_eq!(time_text(&next).as_deref(), Some("-1000-01-02T00:00:00"));
    }
}
