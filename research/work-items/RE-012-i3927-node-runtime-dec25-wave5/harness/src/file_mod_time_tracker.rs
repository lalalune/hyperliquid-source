//! Value of a watched file with the error of its last load, and the message written while one is present.
use base::{Fields, report};
use std::{fmt, hint::black_box};

/// View of a message that limits its length in #115 (0x582a220).
pub struct Short<'a>(pub fmt::Arguments<'a>);
impl fmt::Display for Short<'_> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(f).write_fmt(self.0)
    }
}

#[repr(C)]
pub struct FileModTimeTracker<T> {
    pub head: [u64; 3],
    pub value: T,
    pub error: Option<anyhow::Error>,
    pub tail: [u64; 2],
}
impl<T> FileModTimeTracker<T> {
    pub fn get(&self) -> &T {
        if let Some(e) = &self.error {
            report(
                Fields(None, 0, 0, 0, 0, 0, 0),
                format_args!("{}", Short(format_args!("Last load of FileModTimeTracker failed: {}", e))),
            );
        }
        &self.value
    }
}
