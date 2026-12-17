// Standalone build of the runtime's numeric step formatter.
#![forbid(unsafe_code)]
use std::fmt;
include!("key.rs");

fn main() {
    std::hint::black_box(<BeginBlockKey as fmt::Display>::fmt as *const ());
}
