#![allow(dead_code)]
use std::{fmt::Debug, sync::Arc};
#[derive(Debug)]
struct Entry([u64; 5]);
fn main() {
    std::hint::black_box(<&Arc<Vec<Entry>> as Debug>::fmt as *const ());
}
