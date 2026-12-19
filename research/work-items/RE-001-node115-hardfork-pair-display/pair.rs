use round::Round;
use std::fmt;

#[repr(C)]
pub struct Hardfork(pub u64, pub Round);

impl fmt::Display for &Hardfork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {})", self.0, self.1)
    }
}

pub fn mismatch(actual: &Hardfork, expected: &Hardfork, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Hardfork mismatch hardfork={} expected={}", actual, expected)
}
