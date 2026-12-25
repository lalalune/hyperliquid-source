// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Lazily built process-wide setting (the node's static at 0x64f01c0, once word at +0x18).
use std::sync::LazyLock;

pub struct BuildMode { pub name: String }
static BUILD_MODE: LazyLock<BuildMode> = LazyLock::new(|| BuildMode { name: std::env::args().next().unwrap_or_default() });

/// The value is only forced here. The node's optimised code shows nothing of its use.
pub fn build_mode() { LazyLock::force(&BUILD_MODE); }
