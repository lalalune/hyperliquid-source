/// Stand-in for the lazy value at 0x64f01c0.
static ARGUMENTS: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| std::env::args().skip(1).collect::<Vec<_>>().join(" "));

pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}
