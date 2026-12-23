fn build() -> [usize; 5] {
    [0, 0, 8, 0, 0]
}
fn main() {
    std::hint::black_box(build as *const ());
}
