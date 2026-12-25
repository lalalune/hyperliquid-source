//! The latency observer and what it calls. `keep` holds the functions in the object file; nothing runs.
pub mod daily_liner;
pub mod float_ord;
pub mod observer;
pub mod record_writer;
pub mod frame;
mod window;
use std::hint::black_box;
pub fn keep() {
    black_box(observer::Observer::record as *const ());
    black_box(clock::deadline as *const ());
    black_box(daily_liner::DailyLiner::rotation as *const ());
    black_box(daily_liner::enable as *const ());
    black_box(observer::keep as *const ());
}
