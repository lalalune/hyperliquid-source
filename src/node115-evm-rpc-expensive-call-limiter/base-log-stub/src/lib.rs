//! Stand-in for the out-of-line log sink in the node's `base` crate.
//!
//! This is **not** a reconstruction. Node #115 `evm_rpc` code calls a sink at
//! `0x150b310` in another crate with `(options by reference, fmt::Arguments,
//! &Location)`. Only the call shape is modelled here so that code which inlines the
//! caller side can be compiled: a 24-byte options value whose first word is a
//! null-niche option and whose `u32` at `+0x10` and `u16` at `+0x14` are zero at the
//! observed call sites. Field names and the sink body are placeholders.
#![forbid(unsafe_code)]

use core::fmt;

pub struct LogOptions {
    pub key: Option<&'static str>,
    pub a: u32,
    pub b: u16,
}

impl LogOptions {
    #[inline(always)]
    pub fn new() -> Self {
        Self { key: None, a: 0, b: 0 }
    }
}

/// Front-end macro: options first, then the message wrapped in [`Truncated`].
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => {
        $crate::log_warn(
            $crate::LogOptions::new(),
            format_args!("{}", $crate::Truncated(format_args!($($arg)*))),
        )
    };
}

/// Display adapter the logging front end wraps a message in. In node #115 the
/// adapter instance for `fmt::Arguments` is `0x16e4190`: it formats into a writer
/// with a 10,000-byte budget and appends a 5-byte marker when the budget is used
/// up. The body below is a placeholder with that shape, not a reconstruction.
pub struct Truncated<T>(pub T);

struct Budget<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    left: usize,
}

impl fmt::Write for Budget<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let take = text.len().min(self.left);
        self.left -= take;
        match text.get(..take) {
            Some(head) => self.out.write_str(head),
            None => Ok(()),
        }
    }
}

impl<T: fmt::Display> fmt::Display for Truncated<T> {
    #[inline(never)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut budget = Budget { out: formatter, left: 10_000 };
        fmt::Write::write_fmt(&mut budget, format_args!("{}", self.0))?;
        if budget.left == 0 {
            budget.out.write_str("[...]")?;
        }
        Ok(())
    }
}

impl Default for LogOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Placeholder sink body.
#[inline(never)]
#[track_caller]
pub fn log_warn(options: LogOptions, args: fmt::Arguments<'_>) {
    let location = core::panic::Location::caller();
    eprintln!(
        "{}:{}:{} [{:?} {} {}] {}",
        location.file(),
        location.line(),
        location.column(),
        options.key,
        options.a,
        options.b,
        args
    );
}

/// Placeholder: an out-of-line consumer of a caller location.
#[inline(never)]
pub fn location_line(location: &'static core::panic::Location<'static>) -> u32 {
    location.line()
}
