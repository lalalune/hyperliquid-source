use chrono::{DateTime, Utc};
pub struct Cadence {
    pub interval: f64,
    pub last: Option<DateTime<Utc>>,
}
impl Cadence {
    #[inline(never)]
    pub fn due(&mut self, now: &DateTime<Utc>) -> bool {
        let due = match self.last {
            Some(last) => (*now - last).num_milliseconds() as f64 > self.interval * 1000.0,
            None => true,
        };
        if due {
            self.last = Some(*now);
        }
        due
    }
}
