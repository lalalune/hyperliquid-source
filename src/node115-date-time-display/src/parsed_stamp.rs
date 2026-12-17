#![no_std]
use epoch_fallback::{Error, Fields, fill};
use stamp_writer::Stamp;

fn required(field: Option<u32>, max: u32) -> Result<u32, Error> {
    match field {
        None => Err(Error::Missing),
        Some(x) if x > max => Err(Error::Range),
        Some(x) => Ok(x),
    }
}

/// Logical input fields of the clock converter at 0x1627d60.
pub fn clock(f: Fields) -> Result<[u32; 2], Error> {
    let half = required(f.half, 1)?;
    let hour = required(f.hour, 11)?;
    let minute = required(f.minute, 59)?;
    let second = required(f.second.or(Some(0)), 60)?;
    let fraction = required(f.nanos.or(Some(0)), 999_999_999)?;
    if f.nanos.is_some() && f.second.is_none() {
        return Err(Error::Missing);
    }
    let base = (half * 12 + hour) * 3600 + minute * 60;
    Ok([
        base + second.min(59),
        fraction + u32::from(second == 60) * 1_000_000_000,
    ])
}

fn epoch_seconds(date: u32, seconds: u32, offset: i32) -> i64 {
    let y = i64::from((date as i32) >> 13) - 1;
    let days = 365 * y + y.div_euclid(4) - y.div_euclid(100)
        + y.div_euclid(400)
        + i64::from((date >> 4) & 511)
        - 719163;
    days * 86400 + i64::from(seconds) - i64::from(offset)
}

/// The date resolver represents 0x1627430. It must return valid packed
/// dates and preserve any extra date constraints on the second call.
pub fn convert(
    f: Fields,
    epoch: Option<i64>,
    offset: i32,
    mut resolve: impl FnMut(Fields) -> Result<u32, Error>,
) -> Result<Stamp, Error> {
    let date = resolve(f);
    let time = clock(f);
    if let (Ok(date), Ok(clock)) = (date, time) {
        if let Some(expected) = epoch {
            let base = epoch_seconds(date, clock[0], offset);
            if expected != base && !(clock[1] >= 1_000_000_000 && expected == base + 1) {
                return Err(Error::Conflict);
            }
        }
        return Ok(Stamp { date, clock });
    }
    let Some(epoch) = epoch else {
        return Err(date.err().or(time.err()).unwrap());
    };
    if date == Err(Error::Range) || time == Err(Error::Range) {
        return Err(Error::Range);
    }
    if date == Err(Error::Conflict) {
        return Err(Error::Conflict);
    }
    let completed = fill(f, epoch, offset)?;
    Ok(Stamp {
        date: resolve(completed)?,
        clock: clock(completed)?,
    })
}

/// Commit only the five defined bytes on error, as at 0x162818a.
pub fn store(out: &mut [u8; 12], result: Result<Stamp, Error>) {
    match result {
        Ok(stamp) => {
            out[..4].copy_from_slice(&stamp.date.to_le_bytes());
            out[4..8].copy_from_slice(&stamp.clock[0].to_le_bytes());
            out[8..].copy_from_slice(&stamp.clock[1].to_le_bytes());
        }
        Err(error) => {
            out[..4].fill(0);
            out[4] = error as u8;
        }
    }
}
