pub type Time = chrono::NaiveDateTime;

/// Milliseconds since 1970, zero for earlier times. The node's code needs this to be a function of its own.
pub fn ms(t: Time) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}
