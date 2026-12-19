#![allow(dead_code, improper_ctypes)]
use chrono::{DateTime, NaiveDate, Utc};
use node115_base::daily_liner::DailyLiner as Writer;
use std::collections::VecDeque;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    last: Option<(u64, u64)>,
    name: String,
    recent: VecDeque<f64>,
    samples: Vec<f64>,
    pending: [u64; 4],
    first: Option<Writer>,
    second: Option<Writer>,
    limit: usize,
    totals: [u64; 3],
    threshold: f64,
    period: f64,
    anchor: DateTime<Utc>,
    cap: usize,
    date: NaiveDate,
    day: DateTime<Utc>,
    window: DateTime<Utc>,
    scaled: bool,
    mode: bool,
}
const _: () = {
    assert!(size_of::<Observer>() == 608);
    assert!(std::mem::offset_of!(Observer, first) == 0x98);
    assert!(std::mem::offset_of!(Observer, second) == 0x148);
    assert!(std::mem::offset_of!(Observer, mode) == 0x25d);
};
unsafe extern "Rust" {
    fn factor() -> f64;
}
fn nonnegative(x: f64) -> f64 {
    use std::num::FpCategory::*;
    match x.classify() {
        Zero => x,
        Normal | Subnormal if x.is_sign_positive() => x,
        _ => 0.,
    }
}
#[unsafe(no_mangle)]
pub fn observe(mode: bool, name: &str, seconds: f64) -> Observer {
    let now = Utc::now();
    let first = None;
    let second = None;
    Observer {
        name: name.to_owned(),
        date: Utc::now().date_naive(),
        totals: [0; 3],
        limit: 2000,
        recent: VecDeque::new(),
        samples: Vec::new(),
        pending: [0; 4],
        first,
        second,
        threshold: nonnegative(seconds * unsafe { factor() }),
        mode,
        period: 30.,
        anchor: now,
        scaled: false,
        secondary: None,
        day: now,
        cap: 1000,
        window: now,
        last: None,
    }
}
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(std::ptr::drop_in_place::<Observer> as *const ());
    std::hint::black_box(
        std::ptr::drop_in_place::<node115_base::record_writer::RecordWriter> as *const (),
    );
}
