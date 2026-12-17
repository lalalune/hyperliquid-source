use std::fmt;
#[no_mangle]
pub static DEBUG: fn(&nybbles::Nibbles, &mut fmt::Formatter<'_>) -> fmt::Result = fmt::Debug::fmt;
fn main() {
    std::hint::black_box(DEBUG);
}
