//! `Vec::from_iter` over the length-checked rows of a hybrid map (static comparison only, never run).
#![allow(dead_code)]
extern crate alloc_sel as _;

mod names;
mod weight;

fn main() {
    names::keep();
    weight::keep();
}
