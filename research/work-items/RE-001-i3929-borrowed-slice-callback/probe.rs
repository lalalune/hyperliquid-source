extern "C-unwind" {
    fn emit(s: usize, p: *const u8, n: usize) -> usize;
}
unsafe fn build(x: &*const (*const u8, usize), sink: usize) -> usize {
    let (p, n) = **x;
    emit(sink, p.add(16), n)
}
fn main() {
    std::hint::black_box(build as *const ());
}
