//! Helper crate (MIT): the saturating add that ThinLTO inlines across crates,
//! as in RE-010-node115-exchange-three-bodies.
use chrono::{NaiveDateTime, TimeDelta};

pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}
