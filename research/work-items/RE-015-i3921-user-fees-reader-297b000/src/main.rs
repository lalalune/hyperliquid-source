//! Code generation harness for the two call sites. Only the test binary runs.
#![forbid(unsafe_code)]
#![allow(dead_code)]
mod reader;
fn main() {
    std::hint::black_box(reader::cached as fn(&_, &_, _) -> _);
}
