//! Collectors `Vec::from_iter` over a consuming B-tree iterator (static comparison only, never run).
//! Optional parts behind `--cfg` names decide how rustc merges the codegen units; see README.md.
#![allow(dead_code)]
extern crate alloc_sel as _;

mod hist;
mod event;
mod flag;
mod price;
mod vault;
mod maps;
mod item;
mod ring;
mod weight;

fn main() {
    hist::keep();
    event::keep();
    flag::keep();
    price::keep();
    vault::keep();
    maps::keep();
    item::keep();
    ring::named::keep();
    ring::oracle::keep();
    ring::stakes::keep();
    weight::keep();
}
