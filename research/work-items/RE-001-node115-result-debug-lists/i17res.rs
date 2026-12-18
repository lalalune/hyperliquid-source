#![allow(dead_code)]
use std::fmt::{Debug, Formatter};
struct Report(Box<u64>);
unsafe extern "Rust" {
    fn report(value: &u64, f: &mut Formatter<'_>) -> std::fmt::Result;
}
impl Debug for Report {
    #[inline(always)]
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        unsafe { report(&self.0, f) }
    }
}
#[derive(Debug)]
struct BlockError([u64; 3]);
#[derive(Debug)]
struct Item([u64; 2]);
fn main() {
    std::hint::black_box(<&Result<u64, Report> as Debug>::fmt as *const ());
    std::hint::black_box(<&Result<Vec<Item>, BlockError> as Debug>::fmt as *const ());
}
