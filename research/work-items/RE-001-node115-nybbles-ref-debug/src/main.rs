use nybbles::Nibbles;
use std::fmt::Debug;

fn main() {
    std::hint::black_box(<&Nibbles as Debug>::fmt as fn(_, _) -> _);
    std::hint::black_box(<&&Nibbles as Debug>::fmt as fn(_, _) -> _);
}
