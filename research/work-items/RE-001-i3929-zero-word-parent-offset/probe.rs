fn build(s: &[usize; 4]) -> bool {
    s[3] == 0
}
fn main() {
    std::hint::black_box(build as *const ());
}
