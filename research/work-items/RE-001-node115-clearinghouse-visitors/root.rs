#![forbid(unsafe_code)]
fn main() {
    probe::exercise(std::hint::black_box(&[]))
}
