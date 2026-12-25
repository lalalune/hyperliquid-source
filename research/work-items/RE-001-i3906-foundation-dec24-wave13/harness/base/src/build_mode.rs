//! Stand-in for the lazily built argument summary.
use std::sync::LazyLock;
pub(crate) static ARGUMENTS: LazyLock<String> = LazyLock::new(summary);
#[inline(never)]
fn summary() -> String { std::env::args().collect::<Vec<_>>().join(" ") }
