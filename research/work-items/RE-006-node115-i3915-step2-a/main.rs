use side::*;
include!("construct.rs");
// Retain the three monomorphizations in the saved ThinLTO objects.
fn main() {
    std::hint::black_box(side::ordinary as *const ());
    std::hint::black_box(pair::<2> as *const ());
    std::hint::black_box(side::shifted as *const ());
}
