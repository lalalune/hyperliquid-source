//! The two concrete Debug objects supplied at the L1 callers in #115.
#![forbid(unsafe_code)]
use core::fmt::Debug;

#[derive(Debug)]
pub struct Time(pub chrono::NaiveDateTime);

#[inline(never)]
pub fn context_time(value: &Time) -> &dyn Debug {
    value
}

#[inline(never)]
pub fn encoding_failure(value: &rmp_serde::encode::Error) -> &dyn Debug {
    value
}
