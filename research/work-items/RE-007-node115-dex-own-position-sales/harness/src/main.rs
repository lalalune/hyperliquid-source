//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

fn main() {
    black_box((l1::backstop::keep(), l1::sale::keep()));
}
