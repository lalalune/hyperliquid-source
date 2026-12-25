//! Keeps the functions of the libraries. Nothing runs.
#![forbid(unsafe_code)]
use std::hint::black_box;

fn main() {
    tables::all();
    tables::users::all();
    black_box(tables::users::writer as *const ());
    black_box(base_liner::daily_liner::keep as *const ());
    db_routes::users::all();
    black_box(db_routes::users::writer as *const ());
    release::users::all();
    black_box(release::users::writer as *const ());
}
