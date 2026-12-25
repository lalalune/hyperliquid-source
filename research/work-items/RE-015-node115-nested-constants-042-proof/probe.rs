// MIT. Link the same two Debug forms as gconst_app plus a bounded reference.
#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use gconst_gc::Chain;
use limited_display::LimitedDisplay;
use std::{fmt::Debug, hint::black_box};

fn main() {
    let chain = black_box(Chain::Mainnet);
    let reference = black_box(&chain);
    let value: &dyn Debug = black_box(&chain);
    let borrowed: &dyn Debug = black_box(&reference);
    let wrapper = LimitedDisplay(reference);
    let limited: &dyn Debug = black_box(&wrapper);
    println!("{value:?} {borrowed:?} {limited:?}");
}
