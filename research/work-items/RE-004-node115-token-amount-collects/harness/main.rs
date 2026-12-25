#![no_main]
#[unsafe(no_mangle)]
pub extern "C" fn main() -> usize {
    collects::keep()
}
