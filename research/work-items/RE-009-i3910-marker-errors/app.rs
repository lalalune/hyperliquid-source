#![forbid(unsafe_code)]
// Link three independent consumers. The inspection binary is never run.
fn main() {
    std::hint::black_box((a::probe(), b::probe(), c::probe()));
}
