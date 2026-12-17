// Reuse the pinned reconstruction and its actual path modules in this test crate.
#[path = "../main.rs"]
#[allow(dead_code)]
mod original;
pub use original::*;

#[path = "../grouped.rs"]
mod grouped;
