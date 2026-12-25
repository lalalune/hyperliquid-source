//! Boundary of the UTC cadence. Not its implementation.
use chrono::NaiveDateTime;

pub struct Cadence {
    pub seconds: f64,
    pub last: Option<NaiveDateTime>,
}

impl Cadence {
    #[inline(never)]
    pub fn tick(&mut self, now: &NaiveDateTime) -> bool {
        let due = self.last.is_none_or(|last| *now > last);
        if due {
            self.last = Some(*now);
        }
        due
    }
}
