#![forbid(unsafe_code)]

use addr_lib::{keep_anyhow_str, Address};
use std::hint::black_box;
use std::str::FromStr;

fn main() {
    let parse_fn: fn(&str) -> anyhow::Result<Address> = black_box(Address::from_str);
    let _ = black_box(keep_anyhow_str(black_box("other")));
    let _ = black_box(parse_fn(black_box(
        "0x0000000000000000000000000000000000000000",
    )));
}
