#![forbid(unsafe_code)]

mod diagnostics;

use std::hint::black_box;
use std::io::Error;
use std::process::Child;

fn main() {
    black_box(diagnostics::liner as fn(&&String, Error) -> !);
    black_box(diagnostics::child as fn(&&Child, Error) -> !);
    black_box(diagnostics::launch as fn(&&String, &&Vec<String>, Error) -> !);
    black_box(diagnostics::erased_error as fn(Error) -> Box<dyn std::fmt::Display>);
}
