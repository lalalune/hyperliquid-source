use node115_base::time::{
    absolute_seconds, calendar_hour, from_unix_millis, parse_calendar_time, unix_millis, utc_now,
};
use std::hint::black_box;

#[inline(never)]
pub fn time_roots() {
    black_box(calendar_hour as fn(&_) -> _);
    black_box(parse_calendar_time as fn(&_, &_) -> _);
    black_box(utc_now as fn() -> _);
    black_box(unix_millis as fn(&_) -> _);
    black_box(absolute_seconds as fn(&_, &_) -> _);
    black_box(from_unix_millis as fn(_) -> _);
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
