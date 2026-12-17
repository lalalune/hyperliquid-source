use std::sync::LazyLock;
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

pub(crate) fn arguments() -> &'static str {
    &ARGUMENTS
}
pub(crate) fn is_release() -> bool {
    arguments().contains("release")
}
