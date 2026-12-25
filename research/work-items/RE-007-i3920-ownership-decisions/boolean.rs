// Retain the standard library's error formatter through cross-crate ThinLTO.
#![forbid(unsafe_code)]

#[used]
pub static PARSE_FLAG: fn(&str) -> bool = parse_flag;

fn parse_flag(value: &str) -> bool {
    value.parse::<bool>().unwrap()
}
