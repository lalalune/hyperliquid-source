use chrono::NaiveDateTime;
use std::fmt::{Debug, Display};
pub static DATE_TIME: fn(
    &&'static NaiveDateTime,
    &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result = <&NaiveDateTime as Display>::fmt;
pub static DEBUG: fn(&&'static NaiveDateTime, &mut std::fmt::Formatter<'_>) -> std::fmt::Result =
    <&NaiveDateTime as Debug>::fmt;
fn main() {
    std::hint::black_box((DATE_TIME, DEBUG));
}
