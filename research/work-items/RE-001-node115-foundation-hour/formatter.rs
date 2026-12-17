use std::{
    fmt::{Debug, Formatter},
    hint::black_box,
    num::TryFromIntError,
};
fn main() {
    black_box(<TryFromIntError as Debug>::fmt as fn(&TryFromIntError, &mut Formatter<'_>) -> _);
    black_box(<() as Debug>::fmt as fn(&(), &mut Formatter<'_>) -> _);
}
