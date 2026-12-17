//! Compile-only external diagnostic sink. The logger body is outside this comparison.
use net_utils::rate_config::ReportOptions;
use std::{fmt, hint::black_box};

#[inline(never)]
#[track_caller]
pub fn report(options: ReportOptions, message: fmt::Arguments<'_>) {
    black_box((options, message, std::panic::Location::caller()));
}
