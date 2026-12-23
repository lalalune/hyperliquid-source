extern "C-unwind" {
    fn finish(out: *mut u8, state: *mut u8);
}
#[inline(never)]
unsafe fn child(out: *mut u8, state: *mut u8) {
    finish(out, state)
}
unsafe fn build(out: *mut u8, state: *mut u8) {
    child(out, state)
}
fn main() {
    std::hint::black_box(build as *const ());
}
