#![forbid(unsafe_code)]
use der::Length;
use openssl::error::ErrorStack;
use std::{fmt::Debug, hint::black_box, str::Utf8Error};

// The four Window call sites format a signed 32-bit field. Keep this
// local type independent of the network stack that supplies the value.
#[allow(dead_code)]
#[derive(Debug)]
struct Window(i32);

#[inline(never)]
fn print(v: &dyn Debug) {
    println!("{:?} {:#?}", black_box(v), black_box(v));
}
#[inline(never)]
fn inspect(w: &Window, n: &Length, err: &Utf8Error, stack: &ErrorStack) {
    print(black_box(&w));
    print(black_box(&n));
    print(black_box(&err));
    print(black_box(&stack));
}
fn main() {
    inspect(
        &Window(-1),
        &Length::from(31u8),
        &std::str::from_utf8(black_box(&[255])).unwrap_err(),
        &ErrorStack::get(),
    );
}
