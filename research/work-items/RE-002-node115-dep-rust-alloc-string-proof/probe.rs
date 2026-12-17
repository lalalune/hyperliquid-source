#[no_mangle]
pub fn writer(s: &mut String) -> &mut dyn std::fmt::Write { s }
fn main() { std::hint::black_box(writer(&mut String::new())); }
#[no_mangle]
#[cfg(mixed)]
pub fn grow(v: &mut Vec<u64>, n: usize) { v.reserve(n); }
