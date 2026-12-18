#![forbid(unsafe_code)]
//! The node's time record: a text date and time in a newtype.
use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::Deserialize as De;
use std::fmt;

/// `chrono::NaiveDateTime` as the decoder callers see it: 12 bytes with a nonzero date word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { date: std::num::NonZeroI32, secs: u32, nanos: u32 }
/// 1970-01-01T00:00:00.
impl Default for DateTime {
    fn default() -> Self { DateTime { date: std::num::NonZeroI32::new(1970 << 13 | 1 << 4 | 0xa).unwrap(), nanos: 0, secs: 0 } }
}
impl<'de> Deserialize<'de> for DateTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = DateTime;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a formatted date and time string") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<DateTime, E> { parse_date_time(v).map_err(E::custom) }
        }
        d.deserialize_str(V)
    }
}
#[inline(never)]
fn parse_date_time(v: &str) -> Result<DateTime, &'static str> {
    let mut w = v.split('-').map(|x| x.parse::<i32>().unwrap_or(0));
    let date = w.next().and_then(std::num::NonZeroI32::new).ok_or("input contains invalid characters")?;
    Ok(DateTime { date, secs: w.next().unwrap_or(0) as u32, nanos: w.next().unwrap_or(0) as u32 })
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(pub DateTime);
