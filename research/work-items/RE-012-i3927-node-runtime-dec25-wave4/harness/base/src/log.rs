//! Timestamped warnings.
use chrono::format::{DelayedFormat, StrftimeItems};
use std::sync::LazyLock;

/// Program name, set on first use. The initializer is a stand-in.
static PROGRAM: LazyLock<String> =
    LazyLock::new(|| std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default());

pub fn now() -> DelayedFormat<StrftimeItems<'static>> {
    crate::utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}
pub fn program() -> &'static str {
    PROGRAM.as_str()
}
/// `warning!("text"; name, label: value)`: the text, then each value as `[label: value]`.
#[macro_export]
macro_rules! warning {
    ($text:literal) => {{
        println!("{} WARN >>> {} @@ {}\n", $crate::log::now(), $crate::log::program(), $crate::limited::Limited(format_args!($text)));
    }};
    ($text:literal; $a:ident) => {{
        println!(concat!("{} WARN >>> {} @@ {} @@ [", stringify!($a), ": {:?}]\n"), $crate::log::now(), $crate::log::program(),
            $crate::limited::Limited(format_args!($text)), $crate::limited::Limited(&$a));
    }};
    ($text:literal; $a:ident, $l:ident : $b:ident) => {{
        println!(concat!("{} WARN >>> {} @@ {} @@ [", stringify!($a), ": {:?}] @ [", stringify!($l), ": {:?}]\n"), $crate::log::now(), $crate::log::program(),
            $crate::limited::Limited(format_args!($text)), $crate::limited::Limited(&$a), $crate::limited::Limited(&$b));
    }};
}
