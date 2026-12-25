//! The text that #115 builds once from its arguments: the cell 0x64f01c0 and its initializer 0x1568de0.
//!
//! The panic Locations of #115 are 28:13 for the assertion and 30:26 for the slice. The code below stands on those
//! lines, so a compiled Location can be compared as a whole. rustc reports the position of the `[` of an
//! index expression.
use std::sync::LazyLock;

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| argument_summary());

/// The cached text. #115 reads it through 0x1560a40.
pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}

/// Every argument that does not start with `--`, trimmed and joined by blanks. Of a path with `/cham/` only the
/// file name counts, up to its last dash.
///
/// The end of the slice in line 30 is written out: `String::len` tells the compiler that the length fits in an
/// `isize`, and without that the copy gets a check that #115 does not have.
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
