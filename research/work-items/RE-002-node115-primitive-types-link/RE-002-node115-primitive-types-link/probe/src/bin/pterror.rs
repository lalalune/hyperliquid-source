use primitive_types::H128;
use std::fmt::{Debug, Display, Formatter, Result};
use std::hint::black_box;
use std::str::FromStr;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Error = <H128 as FromStr>::Err;

fn main() {
    black_box(<Error as Display>::fmt as fn(&Error, &mut Formatter) -> Result);
    black_box(<Error as Debug>::fmt as fn(&Error, &mut Formatter) -> Result);
    black_box(H128::from_str as fn(&str) -> _);
}
