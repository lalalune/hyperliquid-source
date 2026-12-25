//! Timestamped warnings, and the log state.
pub mod state;

use chrono::format::{DelayedFormat, StrftimeItems};
use chrono::Utc;
use std::sync::LazyLock;

/// Program name, set on first use. Only the cell's type is the node's; the initializer 0x15689d0 is a stand-in.
pub(crate) static PROGRAM: LazyLock<String> =
    LazyLock::new(|| std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default());

pub fn now() -> DelayedFormat<StrftimeItems<'static>> {
    Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

macro_rules! warning {
    ($($t:tt)*) => {{
        let now = $crate::log::now();
        println!("{} WARN >>> {} @@ {}\n", now, $crate::log::program(), $crate::limited::LimitedDisplay(format_args!($($t)*)));
    }};
}
pub(crate) use warning;

pub fn program() -> &'static str {
    PROGRAM.as_str()
}
