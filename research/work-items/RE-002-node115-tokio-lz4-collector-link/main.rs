//! Keep the report collection reachable for static analysis.
fn main() {
    std::hint::black_box(drain::drain as *const ());
}
