//! Stand-in for the build-mode LazyLock (node state 0x64f01d8, cell 0x64f01c0, initializer 0x1568de0).
use std::sync::LazyLock;

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

#[inline]
pub(crate) fn build_mode() -> &'static str {
    &BUILD_MODE
}
