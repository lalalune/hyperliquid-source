#![forbid(unsafe_code)]
extern crate keys;
mod lookup;
mod fixed_range;
fn main() {
    std::hint::black_box(fixed_range::is_fixed_system_address as *const ());
}
