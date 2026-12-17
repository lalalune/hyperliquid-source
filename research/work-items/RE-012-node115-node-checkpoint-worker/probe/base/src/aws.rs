use crate::{filler, opaque, Error};
use std::hint::black_box;

/// Stand-in for 0x154a8a0, which runs `aws s3 mv`.
#[inline(never)]
pub fn upload(src: &str, dst: &str) -> Result<(), Error> {
    unsafe { opaque(src.as_ptr()) };
    if black_box(dst.len()) == 3 {
        Err(anyhow::anyhow!("no"))
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn other_errors(a: &str) -> [Error; 2] {
    [Error::msg(format!("{a}1")), Error::msg(format!("{a}2"))]
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
