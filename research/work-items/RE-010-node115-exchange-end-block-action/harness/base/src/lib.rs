// SPDX-License-Identifier: MIT
//! The lazily initialized build mode (node static 0x64f01c0, `base/src/build_mode.rs`). Its initializer is a stand-in.
use std::sync::LazyLock;

pub struct BuildMode {
    pub name: String,
}

static BUILD_MODE: LazyLock<BuildMode> = LazyLock::new(|| BuildMode { name: std::env::args().next().unwrap_or_default() });

/// The static is private to this crate: its users get it through a function that is inlined at link time.
pub fn is_debug() -> bool {
    BUILD_MODE.name.is_empty()
}
