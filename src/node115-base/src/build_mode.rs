//! Build mode labels anchored to node #115 `base/src/build_mode.rs` (`0x1564870..0x1564b2b`).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BuildMode {
    Debug,
    Release,
    RunClient,
}

impl BuildMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            BuildMode::Debug => "debug",
            BuildMode::Release => "release",
            BuildMode::RunClient => "run-client",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "debug" => Some(BuildMode::Debug),
            "release" => Some(BuildMode::Release),
            "run-client" => Some(BuildMode::RunClient),
            _ => None,
        }
    }
}

// #115 0x64f01c0. The initializer constructs the argument iterator before the loop.
static ARGUMENTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(from_env);

fn from_env() -> String {
    summarize(std::env::args)
}

/// Return the cached, case-preserving argument summary at 0x1560a40.
///
/// # Panics
/// Initialization encounters non-Unicode arguments or a selected /cham/
/// path with a trailing slash.
pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}

fn summarize<I: Iterator<Item = String>>(args: impl FnOnce() -> I) -> String {
    let mut text = String::new();
    for mut arg in args() {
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
        // The same str::trim_matches specialization is called at 0x1568e9c
        // and 0x15695bb. Interior empty pieces still add a separator.
        text = format!("{} {}", text, arg.trim());
    }
    text.trim().to_owned()
}

/// Reconstruct the string assembled at 0x1568de0, including argv[0].
///
/// # Panics
/// A non-flag argument containing `/cham/` ends in a slash.
pub fn argument_summary(args: impl Iterator<Item = String>) -> String {
    summarize(|| args)
}
