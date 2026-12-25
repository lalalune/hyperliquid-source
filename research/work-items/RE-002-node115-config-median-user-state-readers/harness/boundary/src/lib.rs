//! Link-time stand-ins for callees outside the compared reader. Only their
//! call boundary matters: both are reached through GOT slots in the node.
use std::fmt::{self, Display, Formatter};

/// 0x1500c10: copy the path, expanding a leading ~/ (stand-in).
#[inline(never)]
pub fn expand(path: &str) -> String {
    std::hint::black_box(path).to_owned()
}

/// 0x1500d20: regular-file probe (stand-in).
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

/// node115-base LimitedDisplay: the adapter is instantiated in the caller's unit.
pub struct LimitedDisplay<T>(pub T);

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let text = self.0.to_string();
        f.write_str(&text[..text.len().min(10_000)])
    }
}

