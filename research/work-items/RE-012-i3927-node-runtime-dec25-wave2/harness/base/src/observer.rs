use chrono::{Datelike, NaiveDate};
/// Latency observer stand-in: 608 bytes, day sum at 0x200 and day at 0x240.
#[repr(C)]
pub struct Observer {
    pub name: String,
    pub values: Vec<f64>,
    pub head: [u64; 58],
    pub day_sum: u64,
    pub day_calls: u64,
    pub mid: [u64; 6],
    pub day: NaiveDate,
    pub second: u32,
    pub fine: Option<f64>,
    pub mode: u32,
    pub scaled: bool,
}
impl Observer {
    #[inline(never)]
    pub fn new(mode: u32, name: &str, scale: f64) -> Self {
        Self {
            name: name.to_owned(),
            values: vec![scale],
            head: [0; 58],
            day_sum: 0,
            day_calls: 0,
            mid: [0; 6],
            day: crate::utc::now().date_naive(),
            second: 0,
            fine: None,
            mode,
            scaled: false,
        }
    }
    #[inline(never)]
    #[track_caller]
    pub fn record(&mut self, value: f64, count: u64) {
        let at = std::panic::Location::caller();
        let day = crate::utc::now().date_naive();
        if day != self.day {
            self.day = day;
            self.day_sum = 0;
        }
        self.day_sum = self.day_sum.saturating_add(count);
        self.day_calls = self.day_calls.saturating_add(1 + at.line() as u64 + day.year() as u64);
        self.values.push(value);
    }
}
