extern "C-unwind" {
    fn finish(p: usize, v: usize, n: usize) -> usize;
}
#[no_mangle]
#[inline(never)]
unsafe fn child(p: usize, v: usize, n: usize) -> usize {
    finish(p, v, n)
}
unsafe fn build(p: &usize, v: usize) -> usize {
    child(*p, v, 1)
}
fn main() {
    std::hint::black_box(build as *const ());
}
