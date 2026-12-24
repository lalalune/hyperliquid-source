//! Stand-ins for the start time and the address lookup 0x1562670.
use chrono::{DateTime, Utc};
use std::sync::LazyLock;
pub(crate) static START: LazyLock<DateTime<Utc>> = LazyLock::new(Utc::now);
#[inline(never)]
pub fn addresses() -> (String, String) { std::hint::black_box((String::new(), String::new())) }
