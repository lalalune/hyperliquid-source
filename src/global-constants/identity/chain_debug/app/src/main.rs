//! Link root. Formats the selector by value and through a reference so that both
//! `<Chain as Debug>::fmt` and `<&Chain as Debug>::fmt` are emitted. Not compared.
#![forbid(unsafe_code)]
use gconst_gc::Chain;
use std::hint::black_box;

fn main() {
    let chain = black_box(Chain::Mainnet);
    let by_value: &dyn std::fmt::Debug = black_box(&chain);
    let reference = black_box(&chain);
    let by_reference: &dyn std::fmt::Debug = black_box(&reference);
    println!("{by_value:?} {by_reference:?}");
}
