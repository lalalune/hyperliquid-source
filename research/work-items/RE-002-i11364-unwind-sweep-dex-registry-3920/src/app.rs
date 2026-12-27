// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;
fn main() {
    collectors::keys::exercise(std::hint::black_box(&[0; 4]));
}
