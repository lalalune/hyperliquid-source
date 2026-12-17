//! A USD amount newtype whose Display writes the inner f64 with "{}" (the 50-byte writer the lend error calls).
use core::fmt;

pub struct Usd(pub f64);

impl fmt::Display for Usd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
