extern "C-unwind" {
    fn finish(x: *mut u8, y: *mut u8);
}
unsafe fn build(x: *mut u8, y: *mut u8) {
    finish(x, y)
}
fn main() {
    std::hint::black_box(build as *const ());
}
