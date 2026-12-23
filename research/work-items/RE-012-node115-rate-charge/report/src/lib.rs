//! The out-of-line logger reached through the GOT at 0x59db5f2. It takes the
//! fields by reference, the message and the caller location. Its body is a
//! boundary stand-in and is not compared.
use net_utils::rate_config::LogFields;
use std::{fmt, hint::black_box};

#[inline(never)]
#[track_caller]
pub fn log(fields: LogFields, message: fmt::Arguments<'_>) {
    black_box((&fields, &message, std::panic::Location::caller()));
}
