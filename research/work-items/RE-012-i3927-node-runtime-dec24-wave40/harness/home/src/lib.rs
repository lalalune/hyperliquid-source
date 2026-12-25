//! The library crate that owns the stream.
mod check;
mod lock;
mod more;
pub mod stream;

pub fn run() {
    use std::hint::black_box as bb;
    more::run();
    bb(stream::Stream::apply as fn(_, _) -> _);
    bb(check::other as fn(_, _));
}
