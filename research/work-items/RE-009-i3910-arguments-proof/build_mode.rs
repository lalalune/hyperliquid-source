//! Independent comparison of the lazy process argument summary.
//!
//! This harness compiles as base/src/build_mode.rs so the assertion
//! and slice carry their #115 Location records. No process starts.
//! The callback uses std::env::args including the executable name.
//! It trims each retained item and the resulting joined string.
//! The explicit end of the slice lets rustc prove its length fits.
//!
//! Compile a second &str needle in the same crate for ThinLTO.
//! Its role here is to control the optimization context only.
//! The literal also occurs in the #115 shell runner (RE-002).
//! No call from the callback to that runner is implied.
//!
//! Source lines intentionally align with the observed panic sites.
//! Names and the source of neighboring methods are inferred.

use std::sync::LazyLock;

static ARGUMENTS: LazyLock<String> = LazyLock::new(argument_summary);

fn argument_summary() -> String {
    let mut text = String::new();
    for mut arg in std::env::args() {
        if arg.starts_with("--") {
            continue;
        }
        if arg.contains("/cham/") {
            assert!(!arg.ends_with('/'));
            if let Some(slash) = arg.rfind('/') {
                arg = arg[slash + 1..arg.len()].to_owned();
                if let Some(dash) = arg.rfind('-') {
                    arg = arg[..dash].to_owned();
                }
            }
        }
        text = format!("{} {}", text, arg.trim());
    }
    text.trim().to_owned()
}

pub fn cached_arguments() -> &'static str {
    std::hint::black_box(has_stderr_redirect);
    &ARGUMENTS
}

#[inline(never)]
pub fn has_stderr_redirect(s: &str) -> bool {
    s.contains("2>&1")
}
