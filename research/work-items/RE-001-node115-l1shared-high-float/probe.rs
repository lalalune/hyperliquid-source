#![allow(dead_code)]

use std::fmt::{Debug, Formatter, Result};

struct Scalar(f64);
impl Debug for &Scalar {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        self.0.fmt(f)
    }
}
#[derive(Debug)]
struct Float(Scalar);
fn main() {
    std::hint::black_box(<&Float as Debug>::fmt as fn(_, _) -> _);
}
