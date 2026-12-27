//! Collection of name and description pairs with length checks, in two instances.
#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;

mod pairs;

fn main() {
    black_box(pairs::first::checked as fn(&[(String, String)]) -> Result<Vec<(String, String)>, pairs::Error>);
    black_box(pairs::second::checked as fn(&[(String, String)]) -> Result<Vec<(String, String)>, pairs::Error>);
}
