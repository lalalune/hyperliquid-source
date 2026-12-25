use std::hint::black_box;
fn main() {
    black_box(<probe::Error as std::fmt::Display>::fmt as fn(&probe::Error, &mut std::fmt::Formatter) -> std::fmt::Result);
}
