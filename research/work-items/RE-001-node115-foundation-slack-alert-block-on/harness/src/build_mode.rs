use std::sync::LazyLock;
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

pub fn arguments() -> &'static str {
    &ARGUMENTS
}
