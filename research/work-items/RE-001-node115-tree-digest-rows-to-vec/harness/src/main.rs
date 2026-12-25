//! Collectors `Vec::from_iter` over consuming ring and B-tree iterators (static comparison only, never run).
//! Optional parts behind `--cfg` names decide how rustc merges the codegen units; see README.md.
#![allow(dead_code)]
extern crate alloc_sel as _;

mod digest;
mod hist;
mod flag;
mod ring;
mod weight;

fn main() {
    digest::keep();
    hist::keep();
    flag::keep();
    ring::call::keep();
    ring::stakes::keep();
    weight::keep();
}
