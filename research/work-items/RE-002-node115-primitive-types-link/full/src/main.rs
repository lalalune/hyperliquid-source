use primitive_types::{H128, H160, H256, U256};
use std::fmt::{Debug, Display, Formatter, LowerHex, Result};
use std::hint::black_box;
use std::str::FromStr;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn format<T: LowerHex + Debug + Display>() {
    black_box(<T as LowerHex>::fmt as fn(&T, &mut Formatter) -> Result);
    black_box(<T as Debug>::fmt as fn(&T, &mut Formatter) -> Result);
    black_box(<T as Display>::fmt as fn(&T, &mut Formatter) -> Result);
}

fn main() {
    format::<H128>();
    format::<H160>();
    format::<H256>();
    format::<U256>();
    black_box(U256::div_mod as fn(U256, U256) -> _);
    black_box(H128::from_str as fn(&str) -> _);
    black_box(H160::from_str as fn(&str) -> _);
    black_box(H256::from_str as fn(&str) -> _);
    black_box(U256::from_str as fn(&str) -> _);
}
