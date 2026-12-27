// SPDX-License-Identifier: MIT
//! Stand-in for the lazy build-mode text, no external state.
#![forbid(unsafe_code)]
use std::sync::LazyLock;
static BUILD_MODE: LazyLock<String> = LazyLock::new(String::new);
pub fn touch() -> &'static str {
    LazyLock::force(&BUILD_MODE).as_str()
}
