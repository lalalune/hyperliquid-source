//! Cached argument summary (cell 0x64f01c0).
static ARGUMENTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| crate::text::summary(&std::env::args().collect::<Vec<_>>()));

pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}
