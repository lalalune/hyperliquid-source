//! #115 RPC marker diagnostics. Built by the raw-unexpected comparison crate.
#![forbid(unsafe_code)]
use serde_core::de::Unexpected;
use std::fmt;

/// The shared formatter receives a complete 24-byte unexpected value.
/// JSON changes the unit spelling and uses its own decimal conversion.
pub struct Token<'a>(pub Unexpected<'a>);

impl fmt::Display for Token<'_> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Unexpected::Unit => f.write_str("null"),
            Unexpected::Float(n) => {
                let mut decimal = zmij::Buffer::new();
                write!(f, "floating point `{}`", decimal.format(n))
            }
            other => fmt::Display::fmt(&other, f),
        }
    }
}
