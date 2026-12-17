//! Stand-in for the foundation crate's cached argument summary (`0x1560a40`).
use std::sync::LazyLock;

static SUMMARY: LazyLock<String> = LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

pub fn summary() -> &'static str {
    &SUMMARY
}

/// A second user of the cell, as in the target's directory probe.
pub fn names_a_path() -> bool {
    std::fs::metadata(&*SUMMARY).is_ok()
}
