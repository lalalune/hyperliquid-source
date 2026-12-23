//! MIT. Node 115 outcome template keyword validation (0x44b8050): at most 30 bytes, not empty, no { | } or :.
//! The global allocator of the support module forwards like tikv-jemallocator (sized free); nothing is executed.
#[allow(dead_code)]
#[path = "../../../../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"]
mod support;
use action_error::Error;
pub struct UnvalidatedKeyword(pub String);
#[repr(u8)]
enum Checked { Valid(String), Invalid(String) }
fn bounded(s: String, limit: usize) -> Checked {
    if s.len() < limit + 1 { Checked::Valid(s) } else { Checked::Invalid(s) }
}
#[inline(never)]
fn validate_keyword(k: UnvalidatedKeyword) -> Result<String, Error> {
    let s = match bounded(k.0, 30) { Checked::Valid(s) => s, Checked::Invalid(s) => return Err(Error::too_long(s)) };
    if s.is_empty() { return Err(Error::Invalid("invalid template keyword")); }
    for (_, c) in s.char_indices() {
        if matches!(c, '{' | '|' | '}' | ':') { return Err(Error::Invalid("invalid template keyword")); }
    }
    Ok(s)
}
fn main() {
    let k = UnvalidatedKeyword(std::hint::black_box(String::from("x")));
    std::hint::black_box(validate_keyword(k).is_ok());
}
