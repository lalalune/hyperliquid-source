//! Uses the function twice, so that it stays a function of its own.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;

fn argument() -> String {
    std::env::args().nth(black_box(1)).unwrap_or_default()
}

fn main() {
    let _ = black_box(ext::text::number_text(argument()));
    let _ = black_box(ext::text::number_text(argument()));
}
