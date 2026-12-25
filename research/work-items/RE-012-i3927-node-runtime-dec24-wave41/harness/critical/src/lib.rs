//! Stand-in for the critical-message function at node #115 0x150b310. Only its arguments are modelled.
use std::{fmt, hint::black_box, panic::Location};

/// 24 bytes, all zero at the read.rs call. The meaning of the fields is not claimed.
#[derive(Default)]
pub struct Options {
    pub channel: Option<&'static str>,
    pub f0: bool,
    pub f1: bool,
    pub f2: bool,
    pub f3: bool,
    pub f4: bool,
    pub f5: bool,
}

impl Options {
    pub fn on(mut self) -> Self { self.f0 = true; self }
}

#[inline(never)]
#[track_caller]
pub fn report(options: Options, text: fmt::Arguments<'_>) {
    let Options { channel, f0, f1, f2, f3, f4, f5 } = options;
    black_box(format!("{text}{channel:?}{f0}{f1}{f2}{f3}{f4}{f5}{}", Location::caller()));
}
