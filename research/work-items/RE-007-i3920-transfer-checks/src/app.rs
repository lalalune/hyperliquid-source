//! Keeps the functions. Nothing here is run.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;

fn main() {
    black_box(act::transfer::transfer as fn(&_, _, &_, _) -> _);
    black_box(act::room::dex_room as fn(&_, &_, _) -> _);
    black_box(act::room::release_rows as fn(_));
    black_box(act::room::value as fn(_) -> _);
}
