#![forbid(unsafe_code)]

use std::fmt::{Display, Formatter, Result};
use std::hint::black_box;
use std::str::Utf8Error;

type DisplayReference = fn(&&'static Utf8Error, &mut Formatter<'_>) -> Result;

#[inline(never)]
fn long(haystack: &str) -> bool {
    haystack.contains("--restart-style LoopParent")
}

#[inline(never)]
fn short(haystack: &str) -> bool {
    haystack.contains("2>&1")
}

#[inline(never)]
fn split<'a>(haystack: &'a str, needle: &str) -> Vec<&'a str> {
    haystack.split(needle).collect()
}

fn main() {
    let display: DisplayReference = <&Utf8Error as Display>::fmt;
    black_box(display);
    let haystack = black_box("a test");
    black_box(long(haystack));
    black_box(short(haystack));
    black_box(split(haystack, black_box(" ")));
}
