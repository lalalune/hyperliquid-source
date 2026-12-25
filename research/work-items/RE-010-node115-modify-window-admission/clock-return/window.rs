use chrono::NaiveDateTime;
use std::num::NonZeroU64;
pub struct Counter {
    pub count: u64,
    pub saved: NaiveDateTime,
}

#[inline(never)]
pub fn advance(state: &mut Counter, stamp: &NaiveDateTime, width: NonZeroU64, limit: u64) -> bool {
    let bucket = |t: &NaiveDateTime| t.and_utc().timestamp_millis().max(0) as u64 / width;
    let reset = bucket(&state.saved) < bucket(stamp);
    state.count = if reset {
        1
    } else {
        state.count.saturating_add(1)
    };
    state.saved = *stamp;
    state.count <= limit
}
