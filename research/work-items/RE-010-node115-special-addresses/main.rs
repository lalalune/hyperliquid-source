#![forbid(unsafe_code)]
extern crate keys;
mod special;
fn main() {
    std::hint::black_box(special::within as *const ());
    std::hint::black_box(special::is_special_address as *const ());
}
