#![forbid(unsafe_code)]
use std::fmt::{self, Display, Formatter};

/// Only the two errors reachable from the resume check.
#[repr(u16)]
pub enum ResumeError {
    InvalidDex = 0x156,
    Disabled = 0x178,
}

impl Display for ResumeError {
    #[inline(never)]
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidDex => "Invalid perp DEX",
            Self::Disabled => "Perp DEX disabled",
        })
    }
}
