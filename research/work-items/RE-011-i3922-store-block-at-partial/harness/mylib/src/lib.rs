#![forbid(unsafe_code)]
//! Clean-room MIT stand-ins for node #115 shared helpers that the
//! evm-rpc limiter calls out of line (relocation targets only).
use std::fmt;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct LimitConfig {
    pub max_concurrent: usize,
    pub timeout_secs: f64,
}

#[derive(Default)]
#[repr(C)]
pub struct LogOpts {
    pub throttle: Option<u64>,
    pub a: u32,
    pub b: u16,
}

/// Stand-in for the shared log sink at 0x150b310.
#[inline(never)]
#[track_caller]
pub fn log_sink(opts: &LogOpts, args: fmt::Arguments) {
    std::hint::black_box((opts, args.as_str(), core::panic::Location::caller()));
}

/// Display wrapper standing in for the 10000-byte capped formatter at 0x16e4190.
pub struct Capped<'a>(pub fmt::Arguments<'a>);

impl fmt::Display for Capped<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        std::hint::black_box((f, &self.0, 10000usize));
        Ok(())
    }
}

#[macro_export]
macro_rules! warn_log {
    ($($t:tt)*) => {
        $crate::log_sink(&$crate::LogOpts::default(), format_args!("{}", $crate::Capped(format_args!($($t)*))))
    };
}

#[repr(C)]
pub struct Tracked<T> {
    pub pad0: [u64; 3],
    pub value: T,
    pub pad1: [u64; 3],
    pub error: Option<anyhow::Error>,
    pub pad2: [u64; 2],
}

impl<T> Tracked<T> {
    /// Stand-in for the tracker reload check at 0x16e5ba0.
    #[inline(never)]
    #[track_caller]
    pub fn reload_if_changed(&mut self) -> bool {
        std::hint::black_box((&mut self.pad0, core::panic::Location::caller()));
        std::hint::black_box(false)
    }

    #[inline(always)]
    pub fn get(&self) -> &T {
        if let Some(error) = &self.error {
            warn_log!("Last load of FileModTimeTracker failed: {error}");
        }
        &self.value
    }
}
