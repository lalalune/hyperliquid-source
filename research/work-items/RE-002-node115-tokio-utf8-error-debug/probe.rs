//! RE-002, node #115. Obtain the compiler's own core::str::Utf8Error Debug implementation.
use std::{fmt, hint::black_box, str::Utf8Error};

fn main() {
    let render: fn(&Utf8Error, &mut fmt::Formatter<'_>) -> fmt::Result = fmt::Debug::fmt;
    black_box(render);
}
