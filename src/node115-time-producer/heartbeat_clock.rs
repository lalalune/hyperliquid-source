//! Node #115 heartbeat age arm. Standalone library linked to the two
//! reconstructed crates by the RE-001 foundation-13 verifier.
#![no_std]
#![forbid(unsafe_code)]

use node115_packed_date_difference::{Words, difference};
use node115_time_producer::DateTime;
use node115_time_producer::heartbeat::{HeartbeatClass, HeartbeatError, classify};

fn words(time: DateTime) -> Words {
    Words {
        date_word: time.date.packed as u32,
        seconds_word: time.seconds_of_day,
        nanos_word: time.nanoseconds,
    }
}

/// Age for producer timestamps. The difference helper normalizes the
/// fractional word even across midnight. Future rows clamp to positive zero.
pub fn age_seconds(now: DateTime, row: DateTime) -> Option<f64> {
    let delta = difference(words(now), words(row))?;
    // Negative fractions would be rebalanced before conversion by the
    // caller, but every such result is discarded by its max with zero.
    Some(if delta.seconds < 0 {
        0.0
    } else {
        delta.seconds as f64 + f64::from(delta.nanos) / 1e9
    })
}

/// None represents the packed date helper's rejected input, reachable
/// only when the age is needed. The flag suppresses a high ratio.
pub fn classify_at(
    found: bool,
    numerator: f64,
    denominator: f64,
    threshold: f64,
    flag: bool,
    now: DateTime,
    row: DateTime,
) -> Result<Option<HeartbeatClass>, HeartbeatError> {
    // At zero age Skip is exactly the set of paths reaching 0x5a30450.
    match classify(found, numerator, denominator, threshold, flag, 0.0)? {
        HeartbeatClass::Skip => Ok(age_seconds(now, row).map(|age| {
            if age > 180.0 {
                HeartbeatClass::Age(age)
            } else {
                HeartbeatClass::Skip
            }
        })),
        early => Ok(Some(early)),
    }
}
