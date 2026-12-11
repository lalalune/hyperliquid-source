use node115_time_producer::{DateTime, from_ce_day};

const DECODED_SIZE: usize = 0x27a8;

fn digits(bytes: &[u8]) -> Option<u32> {
    let mut result = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        result = result * 10 + u32::from(byte - b'0');
    }
    Some(result)
}

/// Parse the selected checkpoint calendar spelling including signed Gregorian years.
///
/// The date word shares the reconstructed CE-day calendar flags. The
/// second-60 representation uses the preceding second with a one-billion
/// nanosecond bias. Fractional seconds consume all ASCII digits and retain the first nine.
pub fn parse_checkpoint_clock(text: &str) -> Option<DateTime> {
    let bytes = text.as_bytes();
    let signed = matches!(bytes.first(), Some(b'+' | b'-'));
    let start = usize::from(signed);
    let width = bytes.get(start..)?.iter().position(|byte| *byte == b'-')?;
    if width == 0 || (!signed && width != 4) {
        return None;
    }
    let end = start + width;
    let year: i32 = text.get(..end)?.parse().ok()?;
    let rest = bytes.get(end..)?;
    let base = rest.get(..15)?;
    if base[3] != b'-' || base[6] != b'T' || base[9] != b':' || base[12] != b':' {
        return None;
    }
    let month = digits(&base[1..3])?;
    let day = digits(&base[4..6])?;
    let hour = digits(&base[7..9])?;
    let minute = digits(&base[10..12])?;
    let second = digits(&base[13..15])?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_index = (month - 1) as usize;
    if day == 0 || day > months[month_index] {
        return None;
    }
    let ordinal = months[..month_index].iter().sum::<u32>() + day;
    let prior = i64::from(year) - 1;
    let ce_day = 365 * prior + prior.div_euclid(4) - prior.div_euclid(100)
        + prior.div_euclid(400) + i64::from(ordinal);
    let date = from_ce_day(i32::try_from(ce_day).ok()?)?;

    let fraction = match &rest[15..] {
        [] => 0,
        [b'.', tail @ ..] if !tail.is_empty() => {
            let (significant, extra) = tail.split_at(tail.len().min(9));
            if !extra.iter().all(u8::is_ascii_digit) {
                return None;
            }
            digits(significant)? * 10_u32.pow(9 - significant.len() as u32)
        }
        _ => return None,
    };
    Some(DateTime {
        date,
        seconds_of_day: hour * 3600 + minute * 60 + second.min(59),
        nanoseconds: fraction + u32::from(second == 60) * 1_000_000_000,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockIngressError {
    WrongSize { actual: usize },
    HeightMismatch { expected: u64, actual: u64 },
    CurrentClock,
    PreviousClock,
}

/// Stage the two clock words into a caller-pinned decoded checkpoint fixture.
/// This validates both clock texts before writing either field.
pub fn stage_decoded_clock_pair(
    image: &mut [u8],
    height: u64,
    current: &str,
    previous: &str,
) -> Result<(), ClockIngressError> {
    if image.len() != DECODED_SIZE {
        return Err(ClockIngressError::WrongSize {
            actual: image.len(),
        });
    }
    let actual = u64::from_le_bytes(image[0x28..0x30].try_into().unwrap());
    if actual != height {
        return Err(ClockIngressError::HeightMismatch {
            expected: height,
            actual,
        });
    }
    let current = parse_checkpoint_clock(current).ok_or(ClockIngressError::CurrentClock)?;
    let previous = parse_checkpoint_clock(previous).ok_or(ClockIngressError::PreviousClock)?;
    for (time, region) in [current, previous]
        .into_iter()
        .zip(image[0x60..0x78].chunks_exact_mut(12))
    {
        region[..4].copy_from_slice(&(time.date.packed as u32).to_le_bytes());
        region[4..8].copy_from_slice(&time.seconds_of_day.to_le_bytes());
        region[8..].copy_from_slice(&time.nanoseconds.to_le_bytes());
    }
    Ok(())
}
