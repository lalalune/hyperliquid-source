extern "C-unwind" {
    fn finish(out: *mut u8, state: *mut u8, data: *mut u8, n: usize);
}
#[inline(never)]
unsafe fn child(out: *mut u8, state: *mut u8, data: *mut u8, n: usize) {
    finish(out, state, data, n)
}
unsafe fn build(out: *mut u8, state: *mut u8, data: *mut u8, n: usize) {
    child(out, state, data, n)
}
fn main() {
    std::hint::black_box(build as *const ());
}
