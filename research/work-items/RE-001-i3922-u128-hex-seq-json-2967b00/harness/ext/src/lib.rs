//! Clean-room external boundary for the `[u128]` hex-quantity JSON array
//! reconstruction (node #115 FDE 0x2967b00..0x2967d02, 514 B).
//!
//! Models the cross-crate, non-`dso_local` (`GOTPCREL`) constructor that boxes
//! an I/O failure into a JSON error (`0x64e13c8 -> 0x5c54780`).
//!
//! All crate, type, and function names are descriptive placeholders.

#![forbid(unsafe_code)]
use std::io;

/// One-word boxed error, so `Result<(), JsonError>` is a nullable pointer.
#[derive(Debug)]
pub struct JsonError(Box<ErrorBody>);

#[derive(Debug)]
struct ErrorBody {
    source: io::Error,
    line: usize,
    column: usize,
}

impl JsonError {
    #[cold]
    #[inline(never)]
    pub fn io(source: io::Error) -> Self {
        JsonError(Box::new(ErrorBody {
            source,
            line: 0,
            column: 0,
        }))
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.0.source.kind()
    }

    pub fn position(&self) -> (usize, usize) {
        (self.0.line, self.0.column)
    }
}
