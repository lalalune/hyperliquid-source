#![forbid(unsafe_code)]
extern crate keys;
mod fixed_range;
mod lookup;
mod special;
fn main() {
    std::hint::black_box(fixed_range::is_fixed_system_address as *const ());
    std::hint::black_box(special::within as *const ());
    std::hint::black_box(special::is_special_address as *const ());
}
