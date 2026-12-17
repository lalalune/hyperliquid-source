#![forbid(unsafe_code)]
use std::{collections::BTreeSet, hint::black_box};
#[inline(never)]
fn borrowed(names: &BTreeSet<String>) -> String {
    format!("no checkpoints to load: {names:?}")
}
#[inline(never)]
fn error(names: &BTreeSet<String>) -> String {
    format!("no checkpoints to load: {:?}", *names)
}
fn main() {
    let names: BTreeSet<_> = std::env::args().skip(1).collect();
    let msg = error(black_box(&names));
    assert_eq!(msg, borrowed(&names));
    println!("{msg}");
    println!("{names:#?}");
}
