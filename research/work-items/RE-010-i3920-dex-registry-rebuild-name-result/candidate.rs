// MIT. Independent reconstruction of the complete exact-name visitor.
#![allow(improper_ctypes)]
#[derive(Debug, PartialEq)]
pub enum Disabled { Na, UserDisabled, ValidatorDisabled, M }
static NAMES: [&str; 4] = ["Na", "UserDisabled", "ValidatorDisabled", "m"];
extern "Rust" { #[cold] fn unknown_variant(value: &str, expected: &'static [&'static str]) -> u64; }
#[no_mangle]
pub fn visit(value: &str) -> Result<Disabled, u64> {
    Ok(match value {
        "Na" => Disabled::Na,
        "UserDisabled" => Disabled::UserDisabled,
        "ValidatorDisabled" => Disabled::ValidatorDisabled,
        "m" => Disabled::M,
        _ => return Err(unsafe { unknown_variant(value, &NAMES) }),
    })
}
