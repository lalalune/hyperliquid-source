#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod meta;
pub mod parse;
pub mod text;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    parse::anchor();
    text::anchor();
}
