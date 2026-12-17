#![forbid(unsafe_code)]
include!("modules.rs");
#[path = "../../../src/node115-base/src/daily_liner.rs"]
pub mod daily_liner;
fn main() {
    use daily_liner::DailyLiner;
    use std::{fmt, hint::black_box};
    black_box(DailyLiner::rotation as fn(&DailyLiner, &chrono::NaiveDateTime) -> _);
    black_box(<liner_date::Day as fmt::Display>::fmt as *const ());
    black_box(<liner_date::Hour as fmt::Display>::fmt as *const ());
    black_box(time::calendar_hour as *const ());
    black_box(DailyLiner::into_hourly as *const ());
    black_box(registration::name_suffix as *const ());
    black_box(registration::generated_name as *const ());
    black_box(registration::Registration::strict as *const ());
    black_box(std::ptr::drop_in_place::<registration::Registration> as *const ());
}
