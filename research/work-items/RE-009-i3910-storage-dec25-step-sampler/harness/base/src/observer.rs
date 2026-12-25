//! Layout of the latency observer (608 bytes) with a count and a date. Not its implementation.
use chrono::NaiveDate;

#[repr(C)]
pub struct Observer {
    pub fine: Option<f64>,
    pub name: String,
    samples: Vec<f64>,
    state: [u64; 56],
    pub count: u64,
    more: [u64; 7],
    pub date: NaiveDate,
    times: [u32; 6],
    pub scaled: bool,
    pub mode: u8,
}

const _: () = assert!(size_of::<Observer>() == 608);
const _: () = assert!(std::mem::offset_of!(Observer, count) == 0x200);
const _: () = assert!(std::mem::offset_of!(Observer, date) == 0x240);

impl Observer {
    #[inline(never)]
    pub fn new(mode: u8, factor: f64, name: &str) -> Self {
        Self {
            fine: Some(factor),
            name: name.to_owned(),
            samples: Vec::new(),
            state: [0; 56],
            count: 0,
            more: [0; 7],
            date: NaiveDate::MIN,
            times: [0; 6],
            scaled: false,
            mode,
        }
    }

    #[inline(never)]
    #[track_caller]
    pub fn record(&mut self, value: f64, n: u64) {
        assert!(n > 0, "{value}");
        self.count += n;
        self.samples.push(value);
    }
}
