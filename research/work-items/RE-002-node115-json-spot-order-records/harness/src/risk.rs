//! A time stamp.
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
