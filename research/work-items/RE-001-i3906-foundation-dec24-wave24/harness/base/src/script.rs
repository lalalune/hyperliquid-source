//! Named timers and shell commands.
use std::time::Instant;

/// A numbered name and the moment it was taken.
pub struct Timer {
    pub name: String,
    pub start: Instant,
}

impl Timer {
    pub fn new(name: &str) -> Self {
        Self { name: format!("{name}[id={}]", crate::registration::fresh_suffix() % 10_000), start: Instant::now() }
    }
}
