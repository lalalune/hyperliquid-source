use std::{fmt, hint::black_box};

#[derive(Debug)]
pub struct Report<'a>(pub &'a str);

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[inline(never)]
pub fn report(error: &Report<'_>) {
    tracing::debug!("Failed to parse JSON-RPC params as object: {}", error);
}

fn main() {
    black_box(report as *const ());
}
