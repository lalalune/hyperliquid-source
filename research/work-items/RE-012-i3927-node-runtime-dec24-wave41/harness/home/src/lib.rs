//! The library crate that owns the stream.
pub mod stream;
mod other;

pub fn run() {
    use std::hint::black_box as bb;
    bb(stream::start as fn(_, _) -> _);
    bb(stream::start_one as fn(_, _) -> _);
    bb(stream::task1 as fn(_) -> _);
    bb(stream::task2 as fn(_, _) -> _);
    bb(other::release as fn(_));
}
