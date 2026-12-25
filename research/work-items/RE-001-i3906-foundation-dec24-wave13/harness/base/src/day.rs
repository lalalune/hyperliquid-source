//! A calendar day as text. The formatting itself is a stand-in.
use chrono::{Datelike, NaiveDate, Utc};
use std::fmt;
pub struct Day(pub NaiveDate);
impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:04}{:02}{:02}", self.0.year(), self.0.month(), self.0.day()) }
}
#[inline]
pub fn today() -> Day { Day(Utc::now().date_naive()) }
