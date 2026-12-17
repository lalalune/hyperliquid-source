#![forbid(unsafe_code)]
use std::hint::black_box;
use tracing_core::callsite::{Callsite, DefaultCallsite};

fn project(c: &'static DefaultCallsite) -> &'static dyn Callsite {
    c
}

fn main() {
    black_box(project as *const ());
}
