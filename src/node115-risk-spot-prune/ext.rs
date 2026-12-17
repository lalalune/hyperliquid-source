#[inline(never)]
pub fn report(n: usize, m: usize) {
    std::hint::black_box((n, m));
}
